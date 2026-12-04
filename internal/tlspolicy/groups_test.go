package tlspolicy

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMigrationFallbackNegotiation(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		for _, hybrid := range []bool{false, true} {
			for _, group := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
				name := side + "/" + group.String()
				if hybrid {
					name += "/hybrid"
				}
				t.Run(name, func(t *testing.T) {
					groups := ClassicalFallback()
					if hybrid {
						groups = HybridWithClassicalFallback()
					}
					server := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}}
					client := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}}
					if side == "client" {
						client.CurvePreferences = groups
					} else {
						server.CurvePreferences = groups
					}
					s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
					s.Config.ErrorLog = log.New(io.Discard, "", 0)
					s.TLS = server
					s.StartTLS()
					defer s.Close()
					client.RootCAs = x509.NewCertPool()
					client.RootCAs.AddCert(s.Certificate())
					transport := &http.Transport{TLSClientConfig: client}
					defer transport.CloseIdleConnections()
					response, err := (&http.Client{Transport: transport}).Get(s.URL)
					allowed := group == tls.CurveP384 || (hybrid && (group == tls.X25519MLKEM768 || group == tls.SecP256r1MLKEM768 || group == tls.SecP384r1MLKEM1024))
					if !allowed {
						if err == nil {
							response.Body.Close()
							t.Fatal("unsupported classical or hybrid group negotiated")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					response.Body.Close()
					if response.TLS.CurveID != group {
						t.Fatalf("negotiated %s", response.TLS.CurveID)
					}
				})
			}
		}
	}
}
