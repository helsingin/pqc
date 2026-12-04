package core

import (
	"encoding/json"
	"testing"
	"time"
)

func TestChromeCARuleScopeAndDeadline(t *testing.T) {
	leaf := TLSCertificate{PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: map[string]string{"curve": "P-256"}}
	ca := TLSCertificate{IsCA: true, PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: map[string]string{"curve": "P-384"}}
	weakCA := TLSCertificate{IsCA: true, PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: map[string]string{"curve": "P-256"}}
	unknownCA := TLSCertificate{IsCA: true, PublicKeyAlgorithm: "ECDSA"}
	deadline := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		paths    [][]TLSCertificate
		verified bool
		want     string
	}{
		{"leaf-only-recommendation", [][]TLSCertificate{{leaf, ca}}, true, "pass"},
		{"intermediate", [][]TLSCertificate{{leaf, weakCA, ca}}, true, "fail"},
		{"root", [][]TLSCertificate{{leaf, ca, weakCA}}, true, "fail"},
		{"alternate-paths", [][]TLSCertificate{{leaf, ca}, {leaf, weakCA}}, true, "unknown"},
		{"reverse-alternate-paths", [][]TLSCertificate{{leaf, weakCA}, {leaf, ca}}, true, "unknown"},
		{"unknown-curve", [][]TLSCertificate{{leaf, unknownCA}}, true, "unknown"},
		{"known-bad-and-unknown", [][]TLSCertificate{{leaf, weakCA, unknownCA}}, true, "fail"},
		{"verification-skipped", [][]TLSCertificate{{leaf, ca}}, false, "unknown"},
		{"old-report-no-paths", nil, true, "unknown"},
		{"empty-path", [][]TLSCertificate{{}}, true, "unknown"},
		{"pinned-leaf", [][]TLSCertificate{{leaf}}, true, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
				report := TLSReport{Verified: tc.verified, VerifiedChains: tc.paths, VerificationMode: TLSVerificationCustom, InspectedAt: deadline.Add(offset)}
				a := EvaluateTLSBrowserPolicy(report, time.Time{})
				if a.Status != tc.want || a.DeadlineReached != (offset >= 0) || a.Policy.ID != TLSBrowserPolicyChromeP2562027 || a.VerificationMode != TLSVerificationCustom {
					t.Fatalf("unexpected result: %+v", a)
				}
				if tc.want == "fail" {
					severity := "warning"
					if offset >= 0 {
						severity = "error"
					}
					found := false
					for _, finding := range a.Findings {
						if finding.Severity == severity {
							found = true
						}
					}
					if !found {
						t.Fatalf("missing deadline severity: %+v", a.Findings)
					}
				}
			}
		})
	}
	// Time-zone offsets must not move the enforcement instant.
	a := EvaluateTLSBrowserPolicy(TLSReport{}, deadline.In(time.FixedZone("Helsinki", 2*60*60)))
	if !a.DeadlineReached || a.EvaluatedAt.Location() != time.UTC {
		t.Fatal("deadline timezone mismatch")
	}
}

func TestTLSPathAndBrowserEvidenceBoundToCheckpoint(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	target := TLSReport{Verified: true, VerifiedChains: [][]TLSCertificate{{
		{PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: map[string]string{"curve": "P-384"}},
		{IsCA: true, PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: map[string]string{"curve": "P-256"}},
	}}}
	a := EvaluateTLSBrowserPolicy(target, now)
	target.BrowserAssessment = &a
	report := BuildInventoryReport(nil, []TLSReport{target}, now)
	checkpoint, err := BuildTransparencyCheckpoint(report, now)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"root", "assessment"} {
		var copy InventoryReport
		if err := json.Unmarshal(data, &copy); err != nil {
			t.Fatal(err)
		}
		if err := VerifyTransparencyCheckpoint(copy, checkpoint, nil); err != nil {
			t.Fatal(err)
		}
		if mutation == "root" {
			copy.Targets[0].VerifiedChains[0][1].PublicKeyParameters["curve"] = "P-384"
		} else {
			copy.Targets[0].BrowserAssessment.Status = "pass"
		}
		if err := VerifyTransparencyCheckpoint(copy, checkpoint, nil); err == nil {
			t.Fatalf("%s tampering accepted", mutation)
		}
	}
}
