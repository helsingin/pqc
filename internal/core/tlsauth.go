package core

import (
	"encoding/hex"
	"strings"
)

// TLSObserver identifies the implementation making this connection's observations.
// A helper digest pins executable bytes; it does not attest dynamic libraries.
type TLSObserver struct {
	Backend      string `json:"backend"`
	Version      string `json:"version"`
	HelperSHA256 string `json:"helper_sha256,omitempty"`
}
type TLSAuthentication struct {
	Handshake       string `json:"handshake"`
	CertificatePath string `json:"certificate_path"`
	Status          string `json:"status"`
	Scope           string `json:"scope"`
}

func handshakeFamily(s string) string {
	switch s {
	case "mldsa44", "mldsa65", "mldsa87":
		return "post_quantum"
	case "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512", "ed25519", "ed448", "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512", "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512", "ecdsa_sha1", "rsa_pkcs1_sha1":
		return "classical"
	default:
		return "unknown"
	}
}
func combineFamilies(values []string) string {
	pq, classical := false, false
	if len(values) == 0 {
		return "unknown"
	}
	for _, v := range values {
		switch v {
		case "post_quantum":
			pq = true
		case "classical":
			classical = true
		case "mixed":
			pq = true
			classical = true
		default:
			return "unknown"
		}
	}
	if pq && classical {
		return "mixed"
	}
	if pq {
		return "post_quantum"
	}
	return "classical"
}
func certificateFamily(c TLSCertificate, signature bool) string {
	if signature {
		if c.SignatureOID != "" && pqSignatureName(c.SignatureAlgorithm, c.SignatureOID) != "" {
			return "post_quantum"
		}
		// Only explicitly recognized classical signature OIDs qualify.
		switch c.SignatureOID {
		case "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.10", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4", "1.3.101.112", "1.3.101.113":
			return "classical"
		}
	} else {
		if c.PublicKeyOID != "" && pqSignatureName(c.PublicKeyAlgorithm, c.PublicKeyOID) != "" {
			return "post_quantum"
		}
		switch c.PublicKeyOID {
		case "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10", "1.2.840.10045.2.1", "1.3.101.112", "1.3.101.113":
			return "classical"
		}
	}
	return "unknown"
}

// EvaluateTLSAuthentication separates certificate-path algorithms, the actual
// handshake signature and verified identity. It makes no revocation/audit claim.
func EvaluateTLSAuthentication(r TLSReport) TLSAuthentication {
	a := TLSAuthentication{Handshake: "unknown", CertificatePath: "unknown", Status: "unknown", Scope: "Algorithms on this connection and the observer's locally verified path; no public-Web acceptance, revocation freshness or security certification claim"}
	if observedHandshake(r) {
		a.Handshake = handshakeFamily(r.HandshakeSignature)
	}
	if !r.Verified || r.VerificationError != "" {
		a.Status = "unverified"
		return a
	}
	var families []string
	for _, path := range r.VerifiedChains {
		if len(path) == 0 {
			families = append(families, "unknown")
			continue
		}
		for i, c := range path {
			families = append(families, certificateFamily(c, false))
			if i < len(path)-1 {
				families = append(families, certificateFamily(c, true))
			}
		}
	}
	a.CertificatePath = combineFamilies(families)
	a.Status = combineFamilies([]string{a.Handshake, a.CertificatePath})
	return a
}
func assessHandshake(r TLSReport, id string) (string, string) {
	family := handshakeFamily(r.HandshakeSignature)
	if !observedHandshake(r) || family == "unknown" {
		return "unknown", "The selected handshake signature was not established by this observer on a fresh handshake"
	}
	ok := false
	switch id {
	case CryptoPolicyPQC:
		ok = family == "post_quantum"
	case CryptoPolicyCNSA2:
		ok = r.HandshakeSignature == "mldsa87"
	case CryptoPolicyCNSA1:
		ok = r.HandshakeSignature == "ecdsa_secp384r1_sha384"
		if strings.HasPrefix(r.HandshakeSignature, "rsa_pss_") && strings.HasSuffix(r.HandshakeSignature, "_sha384") && r.Leaf != nil {
			status, _ := assessCertificateKey(*r.Leaf, id)
			ok = status == "pass"
		}
	}
	return decision(ok), "Observed handshake signature on a fresh connection; certificate-path and identity findings are assessed separately"
}

func observedHandshake(r TLSReport) bool {
	if r.Observer == nil || r.Observer.Backend != "openssl" || r.Observer.Version == "" || r.SessionResumed {
		return false
	}
	h, err := hex.DecodeString(r.Observer.HelperSHA256)
	return err == nil && len(h) == 32
}
