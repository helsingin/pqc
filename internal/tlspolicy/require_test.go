package tlspolicy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequiredPQHandshake(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		for _, group := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
			t.Run(side+"/"+group.String(), func(t *testing.T) {
				serverCfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}}
				clientCfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}}
				if side == "client" {
					RequirePQC(clientCfg)
				} else {
					RequirePQC(serverCfg)
				}
				s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
				s.Config.ErrorLog = log.New(io.Discard, "", 0)
				s.TLS = serverCfg
				s.StartTLS()
				defer s.Close()
				clientCfg.RootCAs = x509.NewCertPool()
				clientCfg.RootCAs.AddCert(s.Certificate())
				tr := &http.Transport{TLSClientConfig: clientCfg}
				defer tr.CloseIdleConnections()
				c := &http.Client{Transport: tr}
				response, err := c.Get(s.URL)
				hybrid := group == tls.X25519MLKEM768 || group == tls.SecP256r1MLKEM768 || group == tls.SecP384r1MLKEM1024
				if !hybrid {
					if err == nil {
						response.Body.Close()
						t.Fatal("classical handshake accepted")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				if response.TLS.CurveID != group {
					t.Fatalf("unexpected group: %s", response.TLS.CurveID)
				}
				// Strict key exchange must not disable normal certificate authentication.
				clientCfg.RootCAs = x509.NewCertPool()
				tr.CloseIdleConnections()
				if r, err := c.Get(s.URL); err == nil {
					r.Body.Close()
					t.Fatal("untrusted certificate accepted")
				}
			})
		}
	}
}

func TestRequirePQCVerificationHook(t *testing.T) {
	sentinel := errors.New("previous verifier")
	cfg := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { return sentinel }}
	RequirePQC(cfg)
	if err := cfg.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}); !errors.Is(err, sentinel) {
		t.Fatalf("previous verifier lost: %v", err)
	}
	for _, state := range []tls.ConnectionState{{Version: tls.VersionTLS13, CurveID: tls.X25519}, {Version: tls.VersionTLS12, CurveID: tls.X25519MLKEM768}, {Version: tls.VersionTLS13}} {
		if err := cfg.VerifyConnection(state); err == nil || errors.Is(err, sentinel) {
			t.Fatalf("invalid state reached previous verifier: %v", err)
		}
	}
}

func TestRequiredPQSessionResumption(t *testing.T) {
	serverCfg := &tls.Config{}
	RequirePQC(serverCfg)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ticket")) }))
	s.TLS = serverCfg
	s.StartTLS()
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	clientCfg := &tls.Config{RootCAs: roots, ClientSessionCache: tls.NewLRUClientSessionCache(1)}
	RequirePQC(clientCfg)
	tr := &http.Transport{TLSClientConfig: clientCfg}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr}
	for i := 0; i < 2; i++ {
		response, err := c.Get(s.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 && !response.TLS.DidResume {
			t.Fatal("second connection did not resume")
		}
		tr.CloseIdleConnections()
	}
}
