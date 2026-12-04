package interop

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type MTCOptions struct {
	Verifier       string
	VerifierSHA256 string
	Draft          string
	Certificate    []byte
	CA             []byte
	Policy         []byte
}
type MTCResult struct {
	Schema            string    `json:"schema"`
	Draft             string    `json:"draft"`
	VerifierSHA256    string    `json:"verifier_sha256"`
	CertificateSHA256 string    `json:"certificate_sha256"`
	CASHA256          string    `json:"ca_sha256"`
	PolicySHA256      string    `json:"policy_sha256"`
	ProofVerified     bool      `json:"proof_verified"`
	VerifiedAt        time.Time `json:"verified_at"`
	Output            string    `json:"output"`
	Scope             string    `json:"scope"`
}

// boundedOutput retains diagnostic text without permitting an external verifier
// to allocate unbounded memory. The executable itself is explicitly trusted.
type boundedOutput struct {
	bytes.Buffer
	exceeded bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := (256 << 10) - b.Len()
	if len(p) > remaining {
		b.exceeded = true
		p = p[:remaining]
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}

// VerifyMTCProof invokes a caller-trusted, digest-pinned IETF demo verifier. It
// makes no network requests and handles one actual DER certificate, never a pqc
// modeled JSON artifact. Its result is a proof-only interoperability observation.
func VerifyMTCProof(ctx context.Context, o MTCOptions) (MTCResult, error) {
	r := MTCResult{Schema: "pqc.mtc-proof-interop.v1", Draft: o.Draft, Scope: "Experimental MTC proof/cosigner-policy verification only; not full X.509 validation, TLS authentication or browser acceptance"}
	if ctx == nil {
		return r, fmt.Errorf("interop: context required")
	}
	if o.Draft != "plants-07" {
		return r, fmt.Errorf("interop: explicitly select the supported plants-07 wire format")
	}
	if len(o.Policy) > MaxCertificateBytes {
		return r, fmt.Errorf("interop: policy too large")
	}
	cert, err := CertificateDER(o.Certificate)
	if err != nil {
		return r, err
	}
	ca, err := CertificateDER(o.CA)
	if err != nil {
		return r, err
	}
	executable, err := filepath.Abs(o.Verifier)
	if err != nil {
		return r, err
	}
	file, err := os.Open(executable)
	if err != nil {
		return r, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return r, err
	}
	if !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return r, fmt.Errorf("interop: verifier must be a regular executable within 128 MiB")
	}
	binary, err := io.ReadAll(io.LimitReader(file, (128<<20)+1))
	if err != nil {
		return r, err
	}
	if len(binary) > 128<<20 {
		return r, fmt.Errorf("interop: verifier exceeds 128 MiB")
	}
	if len(o.VerifierSHA256) != 64 || digest(binary) != strings.ToLower(o.VerifierSHA256) {
		return r, fmt.Errorf("interop: trusted verifier digest mismatch")
	}
	dir, err := os.MkdirTemp("", "pqc-mtc-verify-")
	if err != nil {
		return r, err
	}
	defer os.RemoveAll(dir)
	// Execute the bytes that were hashed, avoiding replacement of the original path.
	pinnedExecutable := filepath.Join(dir, "mtc-demo")
	if err := os.WriteFile(pinnedExecutable, binary, 0700); err != nil {
		return r, err
	}
	certPath, caPath, policyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "ca.pem"), filepath.Join(dir, "policy.txt")
	for path, data := range map[string][]byte{certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), caPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca}), policyPath: o.Policy} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			return r, err
		}
	}
	args := []string{"verify", "-version", o.Draft, "-ca-cert", caPath}
	if len(o.Policy) > 0 {
		args = append(args, "-policy", policyPath)
	}
	args = append(args, certPath)
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, pinnedExecutable, args...)
	cmd.WaitDelay = time.Second
	var output boundedOutput
	cmd.Stdout = &output
	cmd.Stderr = &output
	err = cmd.Run()
	if err != nil {
		return r, fmt.Errorf("interop: verifier rejected proof or failed: %w: %s", err, output.String())
	}
	if output.exceeded || !strings.Contains(output.String(), certPath+": OK") {
		return r, fmt.Errorf("interop: missing or oversized verifier result")
	}
	r.ProofVerified = true
	r.VerifierSHA256 = digest(binary)
	r.CertificateSHA256 = digest(cert)
	r.CASHA256 = digest(ca)
	r.PolicySHA256 = digest(o.Policy)
	r.VerifiedAt = time.Now().UTC()
	r.Output = strings.ReplaceAll(output.String(), dir, "<temporary>")
	return r, nil
}
