package tlspolicy

import "crypto/tls"

// HybridWithClassicalFallback retains all supported hybrids and permits only
// P-384 for classical key establishment. Go ignores CurvePreferences ordering;
// removing weaker classical groups is necessary to make this fallback effective.
func HybridWithClassicalFallback() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384}
}

// ClassicalFallback is the interim classical-only transport configuration.
// This does not provide post-quantum protection or CNSA certification.
func ClassicalFallback() []tls.CurveID {
	return []tls.CurveID{tls.CurveP384}
}
