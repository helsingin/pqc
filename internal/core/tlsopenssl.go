package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/helsingin/pqc/internal/strictjson"
)

// OpenSSLInspectOptions selects an explicitly trusted helper. RootPEM is exclusive;
// when absent the helper uses OpenSSL's system trust paths, not Go's root store.
type OpenSSLInspectOptions struct {
	HelperPath          string
	HelperSHA256        string
	RootPEM             []byte
	SignatureAlgorithms []string
}
type opensslObservation struct {
	Schema             string   `json:"schema"`
	Version            string   `json:"openssl_version"`
	TLSVersion         string   `json:"tls_version"`
	CipherSuite        string   `json:"cipher_suite"`
	Group              string   `json:"group"`
	HandshakeSignature string   `json:"handshake_signature"`
	Resumed            bool     `json:"resumed"`
	Verified           bool     `json:"verified"`
	VerificationError  string   `json:"verification_error"`
	RemoteAddress      string   `json:"remote_address"`
	PeerCertificates   [][]byte `json:"peer_certificates"`
	VerifiedChain      [][]byte `json:"verified_chain"`
}
type cappedOutput struct {
	bytes.Buffer
	exceeded bool
}

func (b *cappedOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := (16 << 20) - b.Len()
	if len(p) > remaining {
		p = p[:remaining]
		b.exceeded = true
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}
func trustedHelper(path, expected, dir string) (string, error) {
	if len(expected) != 64 {
		return "", fmt.Errorf("helper requires externally trusted SHA-256")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() > 128<<20 {
		return "", fmt.Errorf("invalid helper file")
	}
	binary, err := io.ReadAll(io.LimitReader(f, (128<<20)+1))
	if err != nil {
		return "", err
	}
	if len(binary) > 128<<20 {
		return "", fmt.Errorf("helper exceeds size limit")
	}
	hash := sha256.Sum256(binary)
	if hex.EncodeToString(hash[:]) != strings.ToLower(expected) {
		return "", fmt.Errorf("helper digest mismatch")
	}
	copyPath := filepath.Join(dir, "tls-observer")
	if err = os.WriteFile(copyPath, binary, 0700); err != nil {
		return "", err
	}
	return copyPath, nil
}
func validatePublicRoots(data []byte) error {
	if len(data) > 1<<20 {
		return fmt.Errorf("PEM roots exceed 1 MiB")
	}
	rest := bytes.TrimSpace(data)
	count := 0
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return fmt.Errorf("trust input must contain public certificates only")
		}
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return fmt.Errorf("invalid root PEM")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return err
		}
		rest = bytes.TrimSpace(tail)
		count++
		if count > 512 {
			return fmt.Errorf("too many roots")
		}
	}
	if data != nil && count == 0 {
		return fmt.Errorf("empty root set")
	}
	return nil
}
func inspectOpenSSL(ctx context.Context, target string, opts TLSInspectOptions) (TLSReport, error) {
	var zero TLSReport
	if ctx == nil {
		return zero, fmt.Errorf("context required")
	}
	if opts.InsecureSkipVerify || opts.RootCAs != nil || len(opts.NextProtos) > 0 {
		return zero, fmt.Errorf("OpenSSL observer requires verified trust, RootPEM instead of RootCAs, and no ALPN override")
	}
	o := opts.OpenSSL
	if err := validatePublicRoots(o.RootPEM); err != nil {
		return zero, err
	}
	policy := opts.CryptoPolicy
	if policy == "" {
		policy = CryptoPolicyPQC
	}
	if _, err := ResolveCryptoPolicy(policy); err != nil {
		return zero, err
	}
	networkTarget, host, err := normalizeTLSTarget(target)
	if err != nil {
		return zero, err
	}
	destination := networkTarget
	if opts.DialAddress != "" {
		h, p, e := net.SplitHostPort(opts.DialAddress)
		n, _ := strconv.Atoi(p)
		if e != nil || net.ParseIP(h) == nil || n < 1 || n > 65535 {
			return zero, fmt.Errorf("dial address must be numeric IP:port")
		}
		destination = opts.DialAddress
	}
	dialHost, port, err := net.SplitHostPort(destination)
	if err != nil {
		return zero, err
	}
	number, e := strconv.Atoi(port)
	if e != nil || number < 1 || number > 65535 {
		return zero, fmt.Errorf("invalid port")
	}
	name := opts.ServerName
	if name == "" {
		name = host
	}
	if name == "" || len(name) > 253 || strings.ContainsAny(name, "\x00\r\n") {
		return zero, fmt.Errorf("invalid server name")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if timeout < time.Millisecond || timeout > 60*time.Second {
		return zero, fmt.Errorf("timeout must be between 1 ms and 60 seconds")
	}
	min, max := opts.MinVersion, opts.MaxVersion
	if min == 0 {
		min = tls.VersionTLS13
	}
	if max == 0 {
		max = min
	}
	if min != max || (min != tls.VersionTLS13 && min != tls.VersionTLS12) {
		return zero, fmt.Errorf("OpenSSL probe requires one explicit TLS version")
	}
	groups := opts.CurvePreferences
	if opts.PQC && len(groups) > 0 {
		return zero, fmt.Errorf("choose PQC defaults or explicit groups")
	}
	if len(groups) == 0 {
		groups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384}
	}
	offered, wire := []string{}, []string{}
	for _, g := range groups {
		v, ok := map[tls.CurveID]string{tls.MLKEM1024: "MLKEM1024", tls.X25519MLKEM768: "X25519MLKEM768", tls.SecP256r1MLKEM768: "SecP256r1MLKEM768", tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024", tls.CurveP256: "P-256", tls.CurveP384: "P-384", tls.CurveP521: "P-521", tls.X25519: "X25519"}[g]
		if !ok {
			return zero, fmt.Errorf("unsupported group")
		}
		wire = append(wire, v)
		offered = append(offered, g.String())
	}
	signatures := "-"
	if len(o.SignatureAlgorithms) > 0 {
		for _, s := range o.SignatureAlgorithms {
			if handshakeFamily(s) == "unknown" {
				return zero, fmt.Errorf("unsupported handshake signature %q", s)
			}
		}
		signatures = strings.Join(o.SignatureAlgorithms, ":")
	}
	dir, err := os.MkdirTemp("", "pqc-tls-observer-")
	if err != nil {
		return zero, err
	}
	defer os.RemoveAll(dir)
	helper, err := trustedHelper(o.HelperPath, o.HelperSHA256, dir)
	if err != nil {
		return zero, err
	}
	caFile := "-"
	mode := TLSVerificationSystem
	if o.RootPEM != nil {
		caFile = filepath.Join(dir, "roots.pem")
		if err = os.WriteFile(caFile, o.RootPEM, 0600); err != nil {
			return zero, err
		}
		mode = TLSVerificationCustom
	}
	bounded, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(bounded, helper, dialHost, port, name, strings.Join(wire, ":"), tlsVersionName(min), caFile, strconv.FormatInt(timeout.Milliseconds(), 10), signatures)
	cmd.WaitDelay = time.Second
	var stdout, stderr cappedOutput
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err = cmd.Run(); err != nil {
		return zero, fmt.Errorf("OpenSSL observer failed: %w: %.4096s", err, stderr.String())
	}
	if stdout.exceeded || stderr.exceeded {
		return zero, fmt.Errorf("observer output too large")
	}
	var raw opensslObservation
	if err = strictjson.Decode(stdout.Bytes(), &raw, true); err != nil {
		return zero, err
	}
	if len(o.SignatureAlgorithms) > 0 && !slices.Contains(o.SignatureAlgorithms, raw.HandshakeSignature) {
		return zero, fmt.Errorf("negotiated signature was not offered")
	}
	h, p, e := net.SplitHostPort(raw.RemoteAddress)
	if e != nil || net.ParseIP(h) == nil || p != port || (net.ParseIP(dialHost) != nil && !net.ParseIP(dialHost).Equal(net.ParseIP(h))) {
		return zero, fmt.Errorf("invalid observed remote address")
	}
	return reportFromOpenSSL(raw, networkTarget, name, mode, offered, min, policy, strings.ToLower(o.HelperSHA256))
}
func reportFromOpenSSL(raw opensslObservation, target, name, mode string, offered []string, version uint16, policy, hash string) (TLSReport, error) {
	var zero TLSReport
	if raw.Schema != "pqc.openssl-observation.v1" || raw.Version == "" || raw.Resumed || raw.TLSVersion != tlsVersionName(version) || raw.CipherSuite == "" {
		return zero, fmt.Errorf("invalid observer schema/handshake parameters")
	}
	groupNames := map[string]tls.CurveID{"MLKEM1024": tls.MLKEM1024, "X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768, "SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024, "prime256v1": tls.CurveP256, "secp256r1": tls.CurveP256, "P-256": tls.CurveP256, "secp384r1": tls.CurveP384, "P-384": tls.CurveP384, "secp521r1": tls.CurveP521, "P-521": tls.CurveP521, "X25519": tls.X25519}
	group, ok := groupNames[raw.Group]
	if !ok {
		return zero, fmt.Errorf("unknown negotiated group %q", raw.Group)
	}
	found := false
	for _, g := range offered {
		found = found || g == group.String()
	}
	if !found {
		return zero, fmt.Errorf("negotiated group was not offered")
	}
	if len(raw.PeerCertificates) == 0 || len(raw.PeerCertificates) > 64 || len(raw.VerifiedChain) > 64 || raw.Verified && (raw.VerificationError != "" || len(raw.VerifiedChain) == 0) || !raw.Verified && (raw.VerificationError == "" || len(raw.VerifiedChain) > 0) {
		return zero, fmt.Errorf("contradictory trust observation")
	}
	peer := []*x509.Certificate{}
	for _, der := range raw.PeerCertificates {
		if len(der) > 1<<20 {
			return zero, fmt.Errorf("certificate too large")
		}
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return zero, e
		}
		peer = append(peer, c)
	}
	r := tlsReportFromState(target, name, tls.ConnectionState{Version: version, CurveID: group, PeerCertificates: peer}, time.Now().UTC())
	r.CipherSuite = raw.CipherSuite
	r.Verified = raw.Verified
	r.VerificationError = raw.VerificationError
	r.VerificationMode = mode
	r.RemoteAddress = raw.RemoteAddress
	r.OfferedKeyExchanges = offered
	r.MinTLSVersion = raw.TLSVersion
	r.MaxTLSVersion = raw.TLSVersion
	r.HandshakeSignature = raw.HandshakeSignature
	r.Observer = &TLSObserver{Backend: "openssl", Version: raw.Version, HelperSHA256: hash}
	if raw.Verified {
		if !bytes.Equal(raw.PeerCertificates[0], raw.VerifiedChain[0]) {
			return zero, fmt.Errorf("verified leaf differs from peer")
		}
		path := []TLSCertificate{}
		for _, der := range raw.VerifiedChain {
			if len(der) > 1<<20 {
				return zero, fmt.Errorf("certificate too large")
			}
			c, e := x509.ParseCertificate(der)
			if e != nil {
				return zero, e
			}
			path = append(path, tlsCertificate(c))
		}
		r.VerifiedChains = [][]TLSCertificate{path}
	}
	auth := EvaluateTLSAuthentication(r)
	r.Authentication = &auth
	assessment, err := EvaluateTLSCryptoPolicy(r, policy)
	if err != nil {
		return zero, err
	}
	r.CryptoAssessment = &assessment
	browser := EvaluateTLSBrowserPolicy(r, r.InspectedAt)
	r.BrowserAssessment = &browser
	if !r.Verified {
		r.Warnings = append(r.Warnings, "certificate identity verification failed")
	}
	if mode == TLSVerificationSystem {
		r.Warnings = append(r.Warnings, "OpenSSL system trust paths are not snapshotted and may differ from Go/browser trust")
	}
	return r, nil
}
