package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/helsingin/pqc"
)

func TestCLI1024AndCryptographicPolicy(t *testing.T) {
	dir := t.TempDir()
	runOK(t, nil, "keys", "create", "--store", dir, "--type", "ml-kem-1024", "--id", "large")
	var ciphertext, plain, inventory bytes.Buffer
	runOKWithOutput(t, bytes.NewReader([]byte("1024 CLI")), &ciphertext, "encrypt", "--store", dir, "--key", "large")
	runOKWithOutput(t, bytes.NewReader(ciphertext.Bytes()), &plain, "decrypt", "--store", dir)
	if plain.String() != "1024 CLI" {
		t.Fatalf("roundtrip: %q", plain.String())
	}
	runOKWithOutput(t, nil, &inventory, "inventory", "scan", "--store", dir, "--crypto-policy", pqc.CryptoPolicyCNSA2)
	var report pqc.InventoryReport
	if err := json.Unmarshal(inventory.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.CryptoPolicy != pqc.CryptoPolicyCNSA2 || len(report.Keys) != 1 || report.Keys[0].CryptoAssessment == nil || report.Keys[0].CryptoAssessment.Status != "pass" {
		t.Fatalf("assessment missing: %s", inventory.String())
	}
}

func TestCLIInspectionCryptoPolicy(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"inspect", "readiness"} {
		var out bytes.Buffer
		runOKWithOutput(t, nil, &out, "tls", command, "--json", "--ca", ca, "--crypto-policy", pqc.CryptoPolicyCNSA2, u.Host)
		var report pqc.TLSReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.BrowserAssessment == nil || report.BrowserAssessment.Policy.ID != pqc.TLSBrowserPolicyChromeP2562027 || len(report.VerifiedChains) == 0 {
			t.Fatalf("missing browser/path evidence: %s", out.String())
		}
		var text bytes.Buffer
		runOKWithOutput(t, nil, &text, "tls", command, "--ca", ca, u.Host)
		if !strings.Contains(text.String(), "browser_policy: chrome-p256-ca-2027-v1") || !strings.Contains(text.String(), "browser_deadline: 2027-03-15") {
			t.Fatalf("missing browser text output: %s", text.String())
		}
		if report.CryptoAssessment == nil || report.CryptoAssessment.Policy.ID != pqc.CryptoPolicyCNSA2 || report.CryptoAssessment.Status != "fail" {
			t.Fatalf("policy not evaluated: %s", out.String())
		}
	}
	var out bytes.Buffer
	runOKWithOutput(t, nil, &out, "readiness", "scan", "--target", u.Host, "--target-ca", ca, "--crypto-policy", pqc.CryptoPolicyCNSA2)
	if !strings.Contains(out.String(), `"id": "cryptographic-policy"`) {
		t.Fatalf("missing readiness policy: %s", out.String())
	}
}

func TestRequiredPQClientRejectsHTTPAndRedirects(t *testing.T) {
	if _, err := newRemoteClient("http://localhost:8080", "", clientTLSOptions{RequirePQC: true}); err == nil {
		t.Fatal("HTTP accepted")
	}
	client, err := newHTTPClient("https", clientTLSOptions{RequirePQC: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg := client.Transport.(*http.Transport).TLSClientConfig
	if err := cfg.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}); err == nil {
		t.Fatal("classical accepted")
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	if err := client.CheckRedirect(req, nil); err == nil {
		t.Fatal("HTTP redirect accepted")
	}
	req = httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	if err := client.CheckRedirect(req, nil); err != nil {
		t.Fatal(err)
	}
}
