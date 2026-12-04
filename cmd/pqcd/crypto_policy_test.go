package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/helsingin/pqc"
	filestore "github.com/helsingin/pqc/store/file"
)

func TestMLKEM1024HTTPAPI(t *testing.T) {
	store, err := filestore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &server{manager: pqc.NewManager(store)}
	post := func(path string, handler http.HandlerFunc, payload any) []byte {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		handler(response, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
		if response.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, response.Code, response.Body.String())
		}
		return response.Body.Bytes()
	}
	post("/v1/keys", s.keys, createKeyRequest{ID: "key", Algorithm: "ml-kem-1024"})
	data := post("/v1/encrypt", s.encrypt, encryptRequest{KeyID: "key", Plaintext: []byte("HTTP 1024"), AAD: []byte("aad")})
	var env pqc.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	if env.KEM != pqc.AlgorithmMLKEM1024 || env.KDF != pqc.KDFHKDFSHA384 {
		t.Fatalf("suite: %+v", env)
	}
	data = post("/v1/decrypt", s.decrypt, decryptRequest{Envelope: env, AAD: []byte("aad")})
	var result decryptResponse
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if string(result.Plaintext) != "HTTP 1024" {
		t.Fatalf("plaintext: %q", result.Plaintext)
	}
}

func TestRequiredPQServerConfiguration(t *testing.T) {
	if _, _, err := buildServerTLSConfig(serverTLSOptions{RequirePQC: true}); err == nil {
		t.Fatal("required PQ accepted plaintext service")
	}
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer fixture.Close()
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	key, err := x509.MarshalPKCS8PrivateKey(fixture.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, enabled, err := buildServerTLSConfig(serverTLSOptions{CertFile: certFile, KeyFile: keyFile, RequirePQC: true})
	if err != nil || !enabled {
		t.Fatalf("config: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.VerifyConnection == nil {
		t.Fatal("enforcement missing")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}); err == nil {
		t.Fatal("classical accepted")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.SecP384r1MLKEM1024}); err != nil {
		t.Fatal(err)
	}
}
