package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func findingStatus(t *testing.T, a CryptoAssessment, subject string) string {
	t.Helper()
	for _, f := range a.Findings {
		if f.Subject == subject {
			return f.Status
		}
	}
	t.Fatalf("missing %s: %+v", subject, a)
	return ""
}

func TestCryptoPoliciesSeparateKeyExchangeAndAuthentication(t *testing.T) {
	for _, policy := range []string{CryptoPolicyPQC, CryptoPolicyCNSA2, CryptoPolicyCNSA1} {
		for _, group := range []string{"X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "CurveP384", "X25519", ""} {
			t.Run(policy+"/"+group, func(t *testing.T) {
				report := TLSReport{TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: group, Verified: true, Certificates: []TLSCertificate{{PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: map[string]string{"curve": "P-256"}, SignatureAlgorithm: "ECDSA-SHA256"}}}
				a, err := EvaluateTLSCryptoPolicy(report, policy)
				if err != nil {
					t.Fatal(err)
				}
				want := "fail"
				if policy == CryptoPolicyPQC && (group == "X25519MLKEM768" || group == "SecP384r1MLKEM1024" || group == "MLKEM1024") || policy == CryptoPolicyCNSA2 && group == "MLKEM1024" || policy == CryptoPolicyCNSA1 && group == "CurveP384" {
					want = "pass"
				}
				if group == "" {
					want = "unknown"
				}
				if got := findingStatus(t, a, "key_exchange"); got != want {
					t.Fatalf("key exchange %s want %s", got, want)
				}
				if findingStatus(t, a, "certificate[0].public_key") != "fail" || findingStatus(t, a, "certificate[0].issuer_signature") != "fail" || findingStatus(t, a, "handshake_signature") != "unknown" || a.Status != "fail" {
					t.Fatalf("authentication conflated with KEX: %+v", a)
				}
			})
		}
	}
}

func TestCryptoPoliciesMissingEvidenceAndParameterSets(t *testing.T) {
	a, err := EvaluateTLSCryptoPolicy(TLSReport{}, CryptoPolicyCNSA2)
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != "unknown" {
		t.Fatalf("empty evidence: %+v", a)
	}
	for _, f := range a.Findings {
		if f.Status != "unknown" {
			t.Fatalf("empty observation: %+v", f)
		}
	}
	for _, tc := range []struct {
		key          TLSCertificate
		policy, want string
	}{
		{TLSCertificate{PublicKeyAlgorithm: "ECDSA"}, CryptoPolicyCNSA1, "unknown"},
		{TLSCertificate{PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: map[string]string{"curve": "P-384"}}, CryptoPolicyCNSA1, "pass"},
		{TLSCertificate{PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: map[string]string{"curve": "P-521"}}, CryptoPolicyCNSA1, "fail"},
		{TLSCertificate{PublicKeyAlgorithm: "RSA"}, CryptoPolicyCNSA1, "unknown"},
		{TLSCertificate{PublicKeyAlgorithm: "RSA", PublicKeyParameters: map[string]string{"bits": "2048"}}, CryptoPolicyCNSA1, "fail"},
		{TLSCertificate{PublicKeyAlgorithm: "RSA", PublicKeyParameters: map[string]string{"bits": "3072"}}, CryptoPolicyCNSA1, "pass"},
		{TLSCertificate{PublicKeyAlgorithm: "Ed25519"}, CryptoPolicyCNSA1, "fail"},
		{TLSCertificate{PublicKeyOID: "2.16.840.1.101.3.4.3.18"}, CryptoPolicyCNSA2, "fail"},
		{TLSCertificate{PublicKeyOID: "2.16.840.1.101.3.4.3.19"}, CryptoPolicyCNSA2, "pass"},
		{TLSCertificate{PublicKeyAlgorithm: "ML-DSA"}, CryptoPolicyCNSA2, "unknown"},
		{TLSCertificate{PublicKeyAlgorithm: "future"}, CryptoPolicyPQC, "unknown"},
	} {
		got, _ := assessCertificateKey(tc.key, tc.policy)
		if got != tc.want {
			t.Fatalf("%+v / %s: %s want %s", tc.key, tc.policy, got, tc.want)
		}
	}
	// Even apparently matching algorithms cannot certify the unobserved handshake or trust path.
	a, err = EvaluateTLSCryptoPolicy(TLSReport{TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "MLKEM1024", Verified: true, Certificates: []TLSCertificate{{PublicKeyOID: "2.16.840.1.101.3.4.3.19", SignatureOID: "2.16.840.1.101.3.4.3.19"}}}, CryptoPolicyCNSA2)
	if err != nil || a.Status != "unknown" {
		t.Fatalf("unobserved data passed: %+v %v", a, err)
	}
	if _, err := ResolveCryptoPolicy("cnsa2-latest"); err == nil {
		t.Fatal("unpinned unknown policy accepted")
	}
}

func TestUnknownCryptoObservationsStayUnknown(t *testing.T) {
	a, err := EvaluateTLSCryptoPolicy(TLSReport{TLSVersion: "future TLS", KeyExchange: "future group", CipherSuite: "future cipher"}, CryptoPolicyCNSA2)
	if err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"tls_version", "key_exchange", "cipher_suite"} {
		if got := findingStatus(t, a, subject); got != "unknown" {
			t.Fatalf("%s: %s", subject, got)
		}
	}
	a, err = EvaluateKeyCryptoPolicy(InventoryEntry{Algorithm: AlgorithmMLKEM1024}, CryptoPolicyCNSA2)
	if err != nil || findingStatus(t, a, "key_use") != "unknown" {
		t.Fatalf("missing use: %+v %v", a, err)
	}
	if name := pqSignatureName("ML-DSA-87", "1.2.3.unknown"); name != "" {
		t.Fatalf("unknown OID overridden: %s", name)
	}
}

func TestIssuerCurveCannotBeInferredFromChildOrHash(t *testing.T) {
	// P-384 leaf signed using SHA-384 by P-256 issuer. The issuer signature must fail.
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: x509.ECDSAWithSHA384}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuer, issuer, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	parsedIssuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), SignatureAlgorithm: x509.ECDSAWithSHA384, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, parsedIssuer, &leafKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	parsedLeaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	child, ca := tlsCertificate(parsedLeaf), tlsCertificate(parsedIssuer)
	if status, _ := assessCertificateKey(child, CryptoPolicyCNSA1); status != "pass" {
		t.Fatal("leaf P-384 not recognized")
	}
	if status, _ := assessCertificateSignature(child, []TLSCertificate{child, ca}, CryptoPolicyCNSA1); status != "fail" {
		t.Fatalf("P-256 issuer passed: %s", status)
	}
	if status, _ := assessCertificateSignature(child, []TLSCertificate{child}, CryptoPolicyCNSA1); status != "unknown" {
		t.Fatalf("missing issuer guessed: %s", status)
	}
}

func TestInventoryPolicyIncludesKeysAndSignedFindings(t *testing.T) {
	keys := []KeyMetadata{{ID: "768", Algorithm: AlgorithmMLKEM768, Use: KeyUseKEM}, {ID: "1024", Algorithm: AlgorithmMLKEM1024, Use: KeyUseKEM}, {ID: "87", Algorithm: AlgorithmMLDSA87, Use: KeyUseSignature}, {ID: "slh", Algorithm: AlgorithmSLHDSASHA2256s, Use: KeyUseSignature}}
	report := BuildInventoryReport(keys, nil, time.Now())
	if err := ApplyCryptoPolicy(&report, CryptoPolicyCNSA2); err != nil {
		t.Fatal(err)
	}
	for _, k := range report.Keys {
		want := "fail"
		if k.ID == "1024" || k.ID == "87" {
			want = "pass"
		}
		if k.CryptoAssessment.Status != want {
			t.Fatalf("key %s: %+v", k.ID, k.CryptoAssessment)
		}
	}
	category := cryptoPolicyCategory(report)
	if category.Status != "fail" {
		t.Fatalf("policy ignored: %+v", category)
	}
	checkpoint, err := BuildTransparencyCheckpoint(report, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	report.Keys[0].CryptoAssessment.Policy.ID = CryptoPolicyPQC
	if err := VerifyTransparencyCheckpoint(report, checkpoint, nil); err == nil {
		t.Fatal("assessment tampering not bound to checkpoint")
	}
	if err := ApplyCryptoPolicy(&report, CryptoPolicyPQC); err != nil {
		t.Fatal(err)
	}
	for _, k := range report.Keys {
		if k.CryptoAssessment.Status != "pass" {
			t.Fatalf("general PQ policy: %+v", k)
		}
	}
}
