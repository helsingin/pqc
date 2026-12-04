// Package tlspolicy configures transport enforcement, separate from inspection.
package tlspolicy

import (
	"crypto/tls"
	"fmt"
)

// RequirePQC forbids classical-only key establishment. It does not assert PQ
// authentication or CNSA compliance. Normal certificate verification is retained.
func RequirePQC(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	previous := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		switch state.CurveID {
		case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		default:
			return fmt.Errorf("required PQ key exchange was not negotiated: %s", state.CurveID)
		}
		if state.Version != tls.VersionTLS13 {
			return fmt.Errorf("required TLS 1.3 was not negotiated")
		}
		if previous != nil {
			return previous(state)
		}
		return nil
	}
}
