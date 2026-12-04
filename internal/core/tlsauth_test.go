package core

import (
	"strings"
	"testing"
)

func TestAuthenticationRequiresObservedHandshakeAndCompletePath(t *testing.T) {
	pq := TLSCertificate{PublicKeyOID: "2.16.840.1.101.3.4.3.18", SignatureOID: "2.16.840.1.101.3.4.3.18"}
	classical := TLSCertificate{PublicKeyOID: "1.2.840.10045.2.1", SignatureOID: "1.2.840.10045.4.3.3"}
	base := TLSReport{Verified: true, HandshakeSignature: "mldsa65", Observer: &TLSObserver{Backend: "openssl", Version: "test", HelperSHA256: strings.Repeat("a", 64)}, VerifiedChains: [][]TLSCertificate{{pq, pq}}}
	cases := []struct {
		name, want string
		modify     func(*TLSReport)
	}{
		{"pq", "post_quantum", func(r *TLSReport) {}},
		{"unknown handshake", "unknown", func(r *TLSReport) { r.Observer = nil }},
		{"untrusted helper", "unknown", func(r *TLSReport) {
			r.Observer = &TLSObserver{Backend: "openssl", Version: "test", HelperSHA256: "bad"}
		}},
		{"resumed", "unknown", func(r *TLSReport) { r.SessionResumed = true }},
		{"identity failure", "unverified", func(r *TLSReport) { r.VerificationError = "hostname mismatch" }},
		{"no path", "unknown", func(r *TLSReport) { r.VerifiedChains = nil }},
		{"mixed path", "mixed", func(r *TLSReport) {
			leaf := pq
			leaf.SignatureOID = classical.SignatureOID
			r.VerifiedChains = [][]TLSCertificate{{leaf, classical}}
		}},
		{"classical handshake", "mixed", func(r *TLSReport) { r.HandshakeSignature = "ecdsa_secp384r1_sha384" }},
		{"all classical", "classical", func(r *TLSReport) {
			r.HandshakeSignature = "ecdsa_secp384r1_sha384"
			r.VerifiedChains = [][]TLSCertificate{{classical, classical}}
		}},
		{"missing OID", "unknown", func(r *TLSReport) {
			c := pq
			c.PublicKeyOID = ""
			c.PublicKeyAlgorithm = "ML-DSA-65"
			r.VerifiedChains = [][]TLSCertificate{{c, pq}}
		}},
		{"unknown alternate path", "unknown", func(r *TLSReport) { r.VerifiedChains = [][]TLSCertificate{{pq, pq}, {{}}} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.modify(&r)
			if got := EvaluateTLSAuthentication(r).Status; got != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
	for _, tc := range []struct{ sig, policy, want string }{{"mldsa65", CryptoPolicyPQC, "pass"}, {"mldsa65", CryptoPolicyCNSA2, "fail"}, {"mldsa87", CryptoPolicyCNSA2, "pass"}, {"ecdsa_secp384r1_sha384", CryptoPolicyCNSA1, "pass"}, {"future", CryptoPolicyPQC, "unknown"}} {
		r := base
		r.HandshakeSignature = tc.sig
		got, _ := assessHandshake(r, tc.policy)
		if got != tc.want {
			t.Fatalf("%s/%s got %s", tc.sig, tc.policy, got)
		}
	}
}
