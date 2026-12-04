package core

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strconv"
)

const (
	CryptoPolicyPQC   = "pqc-v1"
	CryptoPolicyCNSA2 = "cnsa2-2026-v1"
	CryptoPolicyCNSA1 = "cnsa1-transition-2026-v1"
)

// CryptoPolicy pins an assessment to published requirements. An assessment is
// about observed algorithms, not implementation validation or certification.
type CryptoPolicy struct {
	ID      string   `json:"id"`
	Sources []string `json:"sources"`
	Scope   string   `json:"scope"`
}
type CryptoFinding struct {
	Subject  string `json:"subject"`
	Observed string `json:"observed,omitempty"`
	Status   string `json:"status"` // pass, fail, unknown
	Reason   string `json:"reason"`
}
type CryptoAssessment struct {
	Policy   CryptoPolicy    `json:"policy"`
	Status   string          `json:"status"`
	Findings []CryptoFinding `json:"findings"`
}

func ResolveCryptoPolicy(id string) (CryptoPolicy, error) {
	p := CryptoPolicy{ID: id, Scope: "Observed algorithm assessment only; not a compliance or security certification"}
	switch id {
	case CryptoPolicyPQC:
		p.Sources = []string{"https://www.rfc-editor.org/rfc/rfc10024.html", "https://doi.org/10.6028/NIST.FIPS.203", "https://doi.org/10.6028/NIST.FIPS.204", "https://doi.org/10.6028/NIST.FIPS.205"}
	case CryptoPolicyCNSA2:
		p.Sources = []string{"https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF", "https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06"}
		p.Scope += "; TLS rules follow the October 2026 draft, not a final IETF standard"
	case CryptoPolicyCNSA1:
		p.Sources = []string{"https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF"}
		p.Scope += "; CNSA 1.0 is a classical interim profile, not post-quantum protection"
	default:
		return CryptoPolicy{}, fmt.Errorf("unknown cryptographic policy %q", id)
	}
	return p, nil
}

func (a *CryptoAssessment) add(subject, observed, status, reason string) {
	a.Findings = append(a.Findings, CryptoFinding{subject, observed, status, reason})
	if status == "fail" || (status == "unknown" && a.Status != "fail") {
		a.Status = status
	}
}
func decision(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

// EvaluateTLSCryptoPolicy keeps key establishment, subject public keys, issuer
// signatures, handshake authentication and trust coverage as separate findings.
// A single probe is not an enumeration of all supported server configurations.
func EvaluateTLSCryptoPolicy(report TLSReport, id string) (CryptoAssessment, error) {
	p, err := ResolveCryptoPolicy(id)
	if err != nil {
		return CryptoAssessment{}, err
	}
	a := CryptoAssessment{Policy: p, Status: "pass"}
	versionOK := report.TLSVersion == "TLS 1.3"
	if id == CryptoPolicyCNSA1 {
		versionOK = versionOK || report.TLSVersion == "TLS 1.2"
	}
	versionStatus := "unknown"
	switch report.TLSVersion {
	case "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3":
		versionStatus = decision(versionOK)
	}
	a.add("tls_version", report.TLSVersion, versionStatus, "TLS 1.3 required; the classical transition profile also permits TLS 1.2")
	kexOK := false
	switch id {
	case CryptoPolicyPQC:
		switch report.KeyExchange {
		case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024":
			kexOK = true
		}
	case CryptoPolicyCNSA2:
		kexOK = report.KeyExchange == "MLKEM1024"
	case CryptoPolicyCNSA1:
		kexOK = report.KeyExchange == "CurveP384" || report.KeyExchange == "P-384"
	}
	kexStatus := observedDecision(report.KeyExchange, kexOK)
	switch report.KeyExchange {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024", "X25519", "CurveP256", "CurveP384", "CurveP521", "P-256", "P-384", "P-521":
	default:
		kexStatus = "unknown"
	}
	a.add("key_exchange", report.KeyExchange, kexStatus, "PQC readiness, pure ML-KEM-1024 CNSA 2.0, and classical P-384 transition are distinct requirements")
	if id != CryptoPolicyPQC {
		cipherOK := report.CipherSuite == "TLS_AES_256_GCM_SHA384"
		if id == CryptoPolicyCNSA1 && report.TLSVersion == "TLS 1.2" {
			cipherOK = report.CipherSuite == "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" || report.CipherSuite == "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
		}
		cipherStatus := "unknown"
		for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			if suite.Name == report.CipherSuite {
				cipherStatus = decision(cipherOK)
				break
			}
		}
		a.add("cipher_suite", report.CipherSuite, cipherStatus, "This TLS assessment requires AES-256-GCM and SHA-384")
	}
	certs := report.Certificates
	if len(certs) == 0 && report.Leaf != nil {
		certs = []TLSCertificate{*report.Leaf}
	}
	if len(certs) == 0 {
		a.add("certificates", "", "unknown", "No certificates were observed")
	}
	issuers := append([]TLSCertificate(nil), certs...)
	if report.Verified {
		for _, path := range report.VerifiedChains {
			issuers = append(issuers, path...)
		}
	}
	for i, c := range certs {
		prefix := fmt.Sprintf("certificate[%d]", i)
		status, reason := assessCertificateKey(c, id)
		a.add(prefix+".public_key", c.PublicKeyAlgorithm, status, reason)
		status, reason = assessCertificateSignature(c, issuers, id)
		a.add(prefix+".issuer_signature", c.SignatureAlgorithm, status, reason)
	}
	a.add("handshake_signature", "", "unknown", "The selected TLS handshake signature scheme is not exposed by the inspector; certificate signatures do not establish it")
	assessVerifiedPaths(&a, report, id)
	if report.Verified {
		a.add("certificate_verification", report.VerificationMode, "pass", "Certificate verification succeeded; this does not establish post-quantum authentication")
	} else {
		a.add("certificate_verification", report.VerificationMode, "unknown", "Certificate verification was skipped or not established")
		if report.VerificationError != "" {
			a.add("certificate_verification_error", report.VerificationError, "fail", "Certificate verification failed")
		}
	}
	return a, nil
}

// Inspect every returned local verification path, including roots omitted by the
// peer. Root self-signatures are not used to establish trust; assess root keys.
func assessVerifiedPaths(a *CryptoAssessment, report TLSReport, id string) {
	if !report.Verified || len(report.VerifiedChains) == 0 {
		a.add("trust_anchor_algorithms", "", "unknown", "No verified trust paths were captured")
		return
	}
	anchors := CryptoAssessment{Status: "pass"}
	for i, path := range report.VerifiedChains {
		if len(path) == 0 {
			a.add(fmt.Sprintf("verified_chain[%d]", i), "", "unknown", "Empty verified path")
			anchors.add("anchor", "", "unknown", "Missing trust anchor")
			continue
		}
		for j, cert := range path {
			prefix := fmt.Sprintf("verified_chain[%d].certificate[%d]", i, j)
			status, reason := assessCertificateKey(cert, id)
			a.add(prefix+".public_key", cert.PublicKeyAlgorithm, status, reason)
			if j == len(path)-1 {
				anchors.add("anchor", cert.PublicKeyAlgorithm, status, reason)
			} else {
				status, reason = assessCertificateSignature(cert, path[j+1:j+2], id)
				a.add(prefix+".issuer_signature", cert.SignatureAlgorithm, status, reason)
			}
		}
	}
	a.add("trust_anchor_algorithms", "", anchors.Status, "Assessed keys of all captured local trust anchors; root self-signatures are not trust evidence")
}

func observedDecision(value string, ok bool) string {
	if value == "" || value == "unknown" || value == "Unknown" {
		return "unknown"
	}
	return decision(ok)
}

func pqSignatureName(name, oid string) string {
	// OIDs bind the parameter set; generic labels such as ML-DSA are insufficient.
	switch oid {
	case "2.16.840.1.101.3.4.3.17":
		return "ML-DSA-44"
	case "2.16.840.1.101.3.4.3.18":
		return "ML-DSA-65"
	case "2.16.840.1.101.3.4.3.19":
		return "ML-DSA-87"
	}
	// Do not substitute a friendly label for an unrecognized OID.
	if oid != "" {
		return ""
	}

	switch name {
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s":
		return name
	}
	return ""
}

func assessCertificateKey(c TLSCertificate, id string) (string, string) {
	pq := pqSignatureName(c.PublicKeyAlgorithm, c.PublicKeyOID)
	if pq != "" {
		return decision(id == CryptoPolicyPQC || (id == CryptoPolicyCNSA2 && pq == "ML-DSA-87")), "Observed post-quantum signature key parameter set: " + pq
	}
	switch c.PublicKeyAlgorithm {
	case "ECDSA":
		if id != CryptoPolicyCNSA1 {
			return "fail", "ECDSA is classical, regardless of curve size"
		}
		curve := c.PublicKeyParameters["curve"]
		if curve == "" {
			return "unknown", "ECDSA curve was not observed"
		}
		return decision(id == CryptoPolicyCNSA1 && curve == "P-384"), "Observed curve: " + curve + "; the pinned CNSA 1.0 appendix specifies P-384"
	case "RSA":
		if id != CryptoPolicyCNSA1 {
			return "fail", "RSA is classical, regardless of modulus size"
		}
		bits, err := strconv.Atoi(c.PublicKeyParameters["bits"])
		if err != nil || bits <= 0 {
			return "unknown", "RSA modulus size was not observed"
		}
		return decision(id == CryptoPolicyCNSA1 && bits >= 3072), fmt.Sprintf("Observed RSA modulus: %d bits; classical transition requires at least 3072", bits)
	case "Ed25519", "Ed448", "DSA":
		return "fail", "Classical algorithm outside these selected profiles"
	default:
		return "unknown", "Unrecognized or missing public-key algorithm/parameters"
	}
}

func assessCertificateSignature(c TLSCertificate, chain []TLSCertificate, id string) (string, string) {
	pq := pqSignatureName(c.SignatureAlgorithm, c.SignatureOID)
	if pq != "" {
		return decision(id == CryptoPolicyPQC || (id == CryptoPolicyCNSA2 && pq == "ML-DSA-87")), "Observed post-quantum issuer signature parameter set: " + pq
	}
	switch c.SignatureAlgorithm {
	case "SHA256-RSA", "SHA384-RSA", "SHA512-RSA", "SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS", "ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512", "Ed25519", "DSA-SHA1", "DSA-SHA256", "SHA1-RSA", "ECDSA-SHA1", "MD5-RSA":
	default:
		return "unknown", "Unrecognized or missing certificate signature algorithm"
	}
	if id != CryptoPolicyCNSA1 {
		return "fail", "Certificate issuer signature is classical, independent of hybrid key exchange"
	}
	switch c.SignatureAlgorithm {
	case "SHA384-RSA", "SHA384-RSAPSS", "ECDSA-SHA384":
	default:
		return "fail", "Classical transition requires SHA-384 certificate signatures in this pinned profile"
	}
	// An ECDSA-SHA384 label does not identify the issuer's curve. Establish the
	// signer cryptographically from DER rather than guessing from the child key.
	child, err := x509.ParseCertificate(c.RawDER)
	if err == nil {
		for _, candidate := range chain {
			issuer, e := x509.ParseCertificate(candidate.RawDER)
			if e == nil && issuer.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil {
				status, reason := assessCertificateKey(tlsCertificate(issuer), id)
				return status, "Issuer key verified against certificate signature: " + reason
			}
		}
	}
	return "unknown", "Issuer key parameters could not be established from the presented certificate DER"
}

func EvaluateKeyCryptoPolicy(key InventoryEntry, id string) (CryptoAssessment, error) {
	p, err := ResolveCryptoPolicy(id)
	if err != nil {
		return CryptoAssessment{}, err
	}
	a := CryptoAssessment{Policy: p, Status: "pass"}
	use, err := key.Algorithm.Use()
	if err != nil {
		a.add("key_algorithm", string(key.Algorithm), "unknown", "Unsupported key algorithm")
		return a, nil
	}
	ok := id == CryptoPolicyPQC || (id == CryptoPolicyCNSA2 && (key.Algorithm == AlgorithmMLKEM1024 || key.Algorithm == AlgorithmMLDSA87))
	a.add("key_algorithm", string(key.Algorithm), decision(ok), "Algorithm selection only; presence of a key does not establish deployment, custody or module validation")
	a.add("key_use", string(key.Use), observedDecision(string(key.Use), key.Use == use), "Declared key use must match the algorithm")
	return a, nil
}

func ApplyCryptoPolicy(report *InventoryReport, id string) error {
	if _, err := ResolveCryptoPolicy(id); err != nil {
		return err
	}
	for i := range report.Keys {
		a, err := EvaluateKeyCryptoPolicy(report.Keys[i], id)
		if err != nil {
			return err
		}
		report.Keys[i].CryptoAssessment = &a
	}
	for i := range report.Targets {
		a, err := EvaluateTLSCryptoPolicy(report.Targets[i], id)
		if err != nil {
			return err
		}
		report.Targets[i].CryptoAssessment = &a
	}
	report.CryptoPolicy = id
	return nil
}
