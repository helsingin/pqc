package main

import (
	"fmt"

	"github.com/helsingin/pqc/interop"
)

func (a *app) runInterop(args []string) int {
	if len(args) == 0 || args[0] == "help" {
		fmt.Fprintln(a.stderr, `Usage:
  pqc interop mldsa-signature --issuer issuer.pem certificate.pem
  pqc interop mtc-proof --verifier /trusted/mtc-demo --verifier-sha256 HASH --draft plants-07 --ca ca.pem [--cosigner-policy policy.txt] certificate.pem

These are narrowly scoped wire-artifact checks, not full PKIX, TLS or browser trust
verdicts. MTC uses an explicitly trusted external verifier with a pinned digest.`)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	fs := a.flagSet("pqc interop " + args[0])
	switch args[0] {
	case "mldsa-signature":
		issuer := fs.String("issuer", "", "issuer certificate (trust established separately)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			return a.fail(fmt.Errorf("certificate file required"))
		}
		cert, err := readBounded(fs.Arg(0), interop.MaxCertificateBytes)
		if err != nil {
			return a.fail(err)
		}
		ca, err := readBounded(*issuer, interop.MaxCertificateBytes)
		if err != nil {
			return a.fail(err)
		}
		result, err := interop.VerifyMLDSACertificateSignature(cert, ca)
		if err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, result)
	case "mtc-proof":
		verifier := fs.String("verifier", "", "caller-trusted IETF demo executable")
		hash := fs.String("verifier-sha256", "", "expected executable digest")
		draft := fs.String("draft", "", "explicit draft version")
		caFile := fs.String("ca", "", "trusted MTC CA certificate")
		policyFile := fs.String("cosigner-policy", "", "trusted external cosigner policy")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 || *verifier == "" {
			return a.fail(fmt.Errorf("certificate and explicit verifier required"))
		}
		cert, err := readBounded(fs.Arg(0), interop.MaxCertificateBytes)
		if err != nil {
			return a.fail(err)
		}
		ca, err := readBounded(*caFile, interop.MaxCertificateBytes)
		if err != nil {
			return a.fail(err)
		}
		var policy []byte
		if *policyFile != "" {
			policy, err = readBounded(*policyFile, interop.MaxCertificateBytes)
			if err != nil {
				return a.fail(err)
			}
		}
		result, err := interop.VerifyMTCProof(a.ctx, interop.MTCOptions{Verifier: *verifier, VerifierSHA256: *hash, Draft: *draft, Certificate: cert, CA: ca, Policy: policy})
		if err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, result)
	default:
		return a.fail(fmt.Errorf("unknown interop command %q", args[0]))
	}
}
