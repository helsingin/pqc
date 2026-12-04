package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func pathCertificate(t *testing.T, name string, serial int64, ca bool, curve elliptic.Curve, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{"paths.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature, SignatureAlgorithm: x509.ECDSAWithSHA384}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if parent == nil {
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestInspectionCapturesUnsentRootsAndAssessesIssuer(t *testing.T) {
	for _, weakAt := range []string{"none", "root", "intermediate", "leaf"} {
		t.Run(weakAt, func(t *testing.T) {
			curve := func(position string) elliptic.Curve {
				if weakAt == position {
					return elliptic.P256()
				}
				return elliptic.P384()
			}
			root, rootKey := pathCertificate(t, "root", 1, true, curve("root"), nil, nil)
			intermediate, intermediateKey := pathCertificate(t, "intermediate", 2, true, curve("intermediate"), root, rootKey)
			leaf, leafKey := pathCertificate(t, "leaf", 3, false, curve("leaf"), intermediate, intermediateKey)
			roots := x509.NewCertPool()
			roots.AddCert(root)
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("inspection sent application data") }))
			s.Config.ErrorLog = log.New(io.Discard, "", 0)
			s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP384}, Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw, intermediate.Raw}, PrivateKey: leafKey}}}
			s.StartTLS()
			defer s.Close()
			opts := TLSInspectOptions{ServerName: "paths.example", RootCAs: roots, PQC: true, CryptoPolicy: CryptoPolicyCNSA1}
			report, err := InspectTLS(context.Background(), s.URL, opts)
			if err != nil {
				t.Fatal(err)
			}
			if !report.Verified || len(report.Certificates) != 2 || len(report.VerifiedChains) != 1 || len(report.VerifiedChains[0]) != 3 {
				t.Fatalf("missing verified path: %+v", report)
			}
			if report.VerifiedChains[0][2].FingerprintSHA256 != tlsCertificate(root).FingerprintSHA256 {
				t.Fatal("unsent root not captured")
			}
			if report.KeyExchange != tls.CurveP384.String() {
				t.Fatalf("wrong fallback: %s", report.KeyExchange)
			}
			want := "pass"
			if weakAt == "root" || weakAt == "intermediate" {
				want = "fail"
			}
			if report.BrowserAssessment.Status != want {
				t.Fatalf("browser status: %+v", report.BrowserAssessment)
			}
			rootStatus := "pass"
			if weakAt == "root" {
				rootStatus = "fail"
			}
			if findingStatus(t, *report.CryptoAssessment, "trust_anchor_algorithms") != rootStatus || findingStatus(t, *report.CryptoAssessment, "certificate[1].issuer_signature") != rootStatus {
				t.Fatal("root/issuer algorithms not assessed")
			}
			if findingStatus(t, *report.CryptoAssessment, "handshake_signature") != "unknown" {
				t.Fatal("handshake signature inferred")
			}
			for _, f := range report.CryptoAssessment.Findings {
				if f.Subject == "verified_chain[0].certificate[2].issuer_signature" {
					t.Fatal("root self-signature assessed as a path edge")
				}
			}
			// Fail and skip verification on the same endpoint; neither may retain paths.
			opts.ServerName = "wrong.example"
			report, err = InspectTLS(context.Background(), s.URL, opts)
			if err != nil || report.Verified || len(report.VerifiedChains) != 0 || report.BrowserAssessment.Status != "unknown" {
				t.Fatalf("failed trust retained paths: %+v %v", report, err)
			}
			opts.InsecureSkipVerify = true
			report, err = InspectTLS(context.Background(), s.URL, opts)
			if err != nil || len(report.VerifiedChains) != 0 || report.BrowserAssessment.Status != "unknown" {
				t.Fatalf("skipped trust retained paths: %+v %v", report, err)
			}
		})
	}
}

func TestInspectionPreservesAlternateVerifiedPaths(t *testing.T) {
	strongRoot, strongKey := pathCertificate(t, "strong", 1, true, elliptic.P384(), nil, nil)
	weakRoot, weakKey := pathCertificate(t, "weak", 2, true, elliptic.P256(), nil, nil)
	intermediate, intermediateKey := pathCertificate(t, "shared", 3, true, elliptic.P384(), strongRoot, strongKey)
	// Same intermediate key cross-signed by a different trust anchor.
	crossDER, err := x509.CreateCertificate(rand.Reader, intermediate, weakRoot, &intermediateKey.PublicKey, weakKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, leafKey := pathCertificate(t, "leaf", 4, false, elliptic.P384(), intermediate, intermediateKey)
	roots := x509.NewCertPool()
	roots.AddCert(strongRoot)
	roots.AddCert(weakRoot)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("inspection sent application data") }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw, intermediate.Raw, crossDER}, PrivateKey: leafKey}}}
	s.StartTLS()
	defer s.Close()
	report, err := InspectTLS(context.Background(), s.URL, TLSInspectOptions{ServerName: "paths.example", RootCAs: roots, PQC: true})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Verified || len(report.VerifiedChains) != 2 || report.BrowserAssessment.Status != "unknown" {
		t.Fatalf("alternate paths lost: %+v", report)
	}
	statuses := map[string]int{}
	for _, path := range report.BrowserAssessment.Paths {
		statuses[path.Status]++
	}
	if statuses["pass"] != 1 || statuses["fail"] != 1 {
		t.Fatalf("path results conflated: %+v", report.BrowserAssessment)
	}
}
