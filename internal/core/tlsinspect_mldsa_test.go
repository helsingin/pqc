package core

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func nativeMLDSACertificate(t *testing.T, params mldsa.Parameters, classicalIssuer, expired, corrupt bool) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	leafKey, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	var issuerKey crypto.Signer
	if classicalIssuer {
		issuerKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	} else {
		issuerKey, err = mldsa.GenerateKey(params)
	}
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "native probe root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, issuerKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"inspection.example"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if expired {
		leaf.NotAfter = now.Add(-time.Minute)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	if corrupt {
		der[len(der)-1] ^= 1
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}, roots
}

func nativeInspectionServer(t *testing.T, cert tls.Certificate, group tls.CurveID) (string, *atomic.Int32) {
	t.Helper()
	requests := new(atomic.Int32)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}, Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String(), requests
}

func TestNativeMLDSAInspection(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			cert, roots := nativeMLDSACertificate(t, params, false, false, false)
			for _, group := range []tls.CurveID{tls.CurveP384, tls.X25519MLKEM768, tls.MLKEM1024} {
				t.Run(group.String(), func(t *testing.T) {
					addr, requests := nativeInspectionServer(t, cert, group)
					opts := TLSInspectOptions{ServerName: "inspection.example", RootCAs: roots, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}}
					r, err := InspectTLS(context.Background(), addr, opts)
					if err != nil {
						t.Fatal(err)
					}
					auth := EvaluateTLSAuthentication(r)
					if !r.Verified || r.KeyExchange != group.String() || r.HybridPQCKeyExchange != (group == tls.X25519MLKEM768) || len(r.VerifiedChains) != 1 || len(r.VerifiedChains[0]) != 2 || auth.CertificatePath != "post_quantum" || auth.Handshake != "unknown" || auth.Status != "unknown" || r.HandshakeSignature != "" {
						t.Fatalf("incorrect native observation: %+v authentication=%+v", r, auth)
					}
					for _, failure := range []string{"hostname", "trust"} {
						bad := opts
						if failure == "hostname" {
							bad.ServerName = "wrong.example"
						} else {
							bad.RootCAs = x509.NewCertPool()
						}
						r, err = InspectTLS(context.Background(), addr, bad)
						if err != nil || r.Verified || r.VerificationError == "" || len(r.VerifiedChains) != 0 || EvaluateTLSAuthentication(r).Status != "unverified" {
							t.Fatalf("%s failure not recorded: %+v %v", failure, r, err)
						}
					}
					if requests.Load() != 0 {
						t.Fatal("inspection sent an HTTP request")
					}
				})
			}
		})
	}
}

func TestNativeMLDSAInvalidAndMixedPaths(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		classical, expired, corrupt bool
		path                        string
	}{
		{"mixed", true, false, false, "mixed"},
		{"expired", false, true, false, "unknown"},
		{"corrupt-signature", false, false, true, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, roots := nativeMLDSACertificate(t, mldsa.MLDSA87(), tc.classical, tc.expired, tc.corrupt)
			addr, _ := nativeInspectionServer(t, cert, tls.MLKEM1024)
			r, err := InspectTLS(context.Background(), addr, TLSInspectOptions{ServerName: "inspection.example", RootCAs: roots, CurvePreferences: []tls.CurveID{tls.MLKEM1024}})
			if err != nil {
				t.Fatal(err)
			}
			auth := EvaluateTLSAuthentication(r)
			if r.Verified != tc.classical || auth.CertificatePath != tc.path || auth.Handshake != "unknown" {
				t.Fatalf("unexpected result: %+v %+v", r, auth)
			}
			if !tc.classical && (r.VerificationError == "" || len(r.VerifiedChains) != 0) {
				t.Fatal("invalid certificate path accepted")
			}
		})
	}
}
