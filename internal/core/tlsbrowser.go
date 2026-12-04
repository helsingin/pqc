package core

import (
	"fmt"
	"time"
)

const TLSBrowserPolicyChromeP2562027 = "chrome-p256-ca-2027-v1"

// TLSBrowserPolicy assesses one dated browser rule, not browser trust as a whole.
type TLSBrowserPolicy struct {
	ID            string    `json:"id"`
	EffectiveDate time.Time `json:"effective_date"`
	Source        string    `json:"source"`
	Scope         string    `json:"scope"`
}

type TLSBrowserPathAssessment struct {
	PathIndex int             `json:"path_index"`
	Status    string          `json:"status"`
	Findings  []CryptoFinding `json:"findings"`
}

type TLSBrowserAssessment struct {
	Policy          TLSBrowserPolicy `json:"policy"`
	EvaluatedAt     time.Time        `json:"evaluated_at"`
	DeadlineReached bool             `json:"deadline_reached"`
	// pass/fail refer only to this CA-key rule. Mixed or missing paths are unknown.
	Status           string                     `json:"status"`
	VerificationMode string                     `json:"verification_mode,omitempty"`
	Paths            []TLSBrowserPathAssessment `json:"paths,omitempty"`
	Findings         []ReadinessFinding         `json:"findings"`
}

// EvaluateTLSBrowserPolicy applies the announced March 15, 2027 Chrome CA-key
// restriction to every path captured by the local verifier. A pass cannot predict
// Chrome's trust decision: its root store, path building and other rules differ.
// A zero evaluation time uses the observation time, then the current time.
func EvaluateTLSBrowserPolicy(report TLSReport, now time.Time) TLSBrowserAssessment {
	if now.IsZero() {
		now = report.InspectedAt
	}
	if now.IsZero() {
		now = time.Now()
	}
	deadline := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	a := TLSBrowserAssessment{
		Policy: TLSBrowserPolicy{
			ID: TLSBrowserPolicyChromeP2562027, EffectiveDate: deadline,
			Source: "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
			Scope:  "Announced P-256 CA-key restriction on captured local verification paths only; not a Chrome trust verdict, PQ readiness or CNSA assessment. The calendar deadline is represented as midnight UTC.",
		},
		EvaluatedAt: now.UTC(), DeadlineReached: !now.Before(deadline),
		VerificationMode: report.VerificationMode, Status: "unknown",
	}
	if !report.Verified || len(report.VerifiedChains) == 0 {
		a.Findings = append(a.Findings, ReadinessFinding{Severity: "warning", Subject: "verified_paths", Message: "No verified paths available; presented certificates alone cannot establish CA-key compatibility"})
		return a
	}
	for i, path := range report.VerifiedChains {
		result := CryptoAssessment{Status: "pass"}
		if len(path) == 0 || (len(path) == 1 && !path[0].IsCA) {
			result.add("ca_keys", "", "unknown", "No CA path was captured (a directly trusted server certificate is not a public CA chain)")
		}
		for j, cert := range path {
			if j == 0 && !cert.IsCA {
				if cert.PublicKeyAlgorithm == "ECDSA" && cert.PublicKeyParameters["curve"] == "P-256" {
					a.Findings = append(a.Findings, ReadinessFinding{Severity: "info", Subject: fmt.Sprintf("verified_chain[%d].certificate[0]", i), Message: "Google recommends migrating P-256 server keys; this leaf key is outside the announced CA-key restriction"})
				}
				continue
			}
			status, reason := chromeCAKeyStatus(cert)
			subject := fmt.Sprintf("verified_chain[%d].certificate[%d].public_key", i, j)
			result.add(subject, cert.FingerprintSHA256, status, reason)
			if status == "fail" {
				severity, message := "warning", "P-256 CA key requires migration before March 15, 2027 under the announced Chrome rule"
				if a.DeadlineReached {
					severity, message = "error", "P-256 CA key does not satisfy the announced Chrome rule effective March 15, 2027"
				}
				a.Findings = append(a.Findings, ReadinessFinding{Severity: severity, Subject: subject, Message: message})
			}
		}
		a.Paths = append(a.Paths, TLSBrowserPathAssessment{PathIndex: i, Status: result.Status, Findings: result.Findings})
	}
	// All returned paths must agree to make a definite scoped statement. A clean
	// alternate path does not prove which path Chrome will build or accept.
	a.Status = a.Paths[0].Status
	for _, path := range a.Paths[1:] {
		if path.Status != a.Status {
			a.Status = "unknown"
			break
		}
	}
	if a.Status == "unknown" {
		a.Findings = append(a.Findings, ReadinessFinding{Severity: "warning", Subject: "verified_paths", Message: "Path assessments disagree or key evidence is incomplete; browser compatibility remains unknown"})
	} else if a.Status == "pass" {
		a.Findings = append(a.Findings, ReadinessFinding{Severity: "info", Subject: "ca_keys", Message: "Captured paths contain no P-256 CA key; this does not establish Chrome trust or post-quantum authentication"})
	}
	return a
}

func chromeCAKeyStatus(cert TLSCertificate) (string, string) {
	switch cert.PublicKeyAlgorithm {
	case "ECDSA":
		switch cert.PublicKeyParameters["curve"] {
		case "P-256":
			return "fail", "CA uses ECDSA P-256, covered by the announced restriction"
		case "P-224", "P-384", "P-521":
			return "pass", "CA key is outside this specific P-256 restriction; other trust rules still apply"
		default:
			return "unknown", "CA elliptic curve is missing or unrecognized"
		}
	case "RSA", "Ed25519", "DSA":
		return "pass", "CA key is outside this specific P-256 restriction; other trust rules still apply"
	default:
		if pqSignatureName(cert.PublicKeyAlgorithm, cert.PublicKeyOID) != "" {
			return "pass", "CA key is outside this specific P-256 restriction; browser support is not established"
		}
		return "unknown", "CA public-key algorithm is missing or unrecognized"
	}
}
