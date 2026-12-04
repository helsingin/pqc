package migration

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"time"

	"github.com/helsingin/pqc"
)

type Gate struct {
	RequirePQAuthentication bool     `json:"require_pq_authentication,omitempty"`
	RequiredProfiles        []string `json:"required_profiles"`
	RequireVerified         bool     `json:"require_verified"`
	RequireHybrid           bool     `json:"require_hybrid"`
	MaxAgeSeconds           int64    `json:"max_age_seconds"`
}
type GateFinding struct {
	Probe   string   `json:"probe"`
	Reasons []string `json:"reasons"`
}
type GateResult struct {
	Schema      string        `json:"schema"`
	Gate        Gate          `json:"gate"`
	EvaluatedAt time.Time     `json:"evaluated_at"`
	Pass        bool          `json:"pass"`
	Findings    []GateFinding `json:"findings"`
}

func fresh(at, now time.Time, maxAge int64) bool {
	return !at.IsZero() && !at.After(now) && now.Sub(at) <= time.Duration(maxAge)*time.Second
}
func validateClock(now time.Time, maxAge int64) error {
	if now.IsZero() || maxAge < 1 || maxAge > 365*24*60*60 {
		return fmt.Errorf("migration: explicit clock and max age of 1 second..365 days required")
	}
	return nil
}
func EvaluateGate(m Matrix, g Gate, now time.Time) (GateResult, error) {
	r := GateResult{Schema: "pqc.migration-gate.v1", Gate: g, EvaluatedAt: now.UTC(), Pass: true, Findings: []GateFinding{}}
	if err := m.Validate(); err != nil {
		return r, err
	}
	if err := validateClock(now, g.MaxAgeSeconds); err != nil {
		return r, err
	}
	if len(g.RequiredProfiles) == 0 {
		return r, fmt.Errorf("migration: gate requires at least one profile")
	}
	if err := unique(g.RequiredProfiles); err != nil {
		return r, err
	}
	required := map[string]bool{}
	for _, id := range g.RequiredProfiles {
		found := false
		for _, p := range m.Plan.Profiles {
			if p.ID == id {
				found = true
			}
		}
		if !found {
			return r, fmt.Errorf("migration: required profile %q not in plan", id)
		}
		required[id] = true
	}
	probes := map[string]Probe{}
	for _, p := range m.Probes {
		probes[probeKey(p)] = p
	}
	for _, target := range m.Plan.Targets {
		for _, profile := range m.Plan.Profiles {
			if !required[profile.ID] {
				continue
			}
			for _, trust := range m.Plan.Trusts {
				key := probeKey(Probe{TargetID: target.ID, ProfileID: profile.ID, TrustID: trust.ID})
				finding := GateFinding{Probe: key, Reasons: []string{}}
				p, ok := probes[key]
				if !ok {
					finding.Reasons = append(finding.Reasons, "Required probe is missing")
				} else {
					if !fresh(p.StartedAt, now, g.MaxAgeSeconds) {
						finding.Reasons = append(finding.Reasons, "Observation is stale or future-dated; rescan required")
					}
					if p.Outcome != "observed" {
						finding.Reasons = append(finding.Reasons, "Probe was inconclusive; required behavior was not demonstrated")
					} else {
						if g.RequirePQAuthentication && pqc.EvaluateTLSAuthentication(*p.Report).Status != "post_quantum" {
							finding.Reasons = append(finding.Reasons, "Verified PQ authentication was not observed on this connection")
						}
						if g.RequireVerified && !p.Report.Verified {
							finding.Reasons = append(finding.Reasons, "Certificate verification did not succeed")
						}
						if g.RequireHybrid && !p.Report.HybridPQCKeyExchange {
							finding.Reasons = append(finding.Reasons, "Hybrid key exchange was not observed")
						}
					}
				}
				if len(finding.Reasons) > 0 {
					r.Pass = false
					r.Findings = append(r.Findings, finding)
				}
			}
		}
	}
	return r, nil
}

type Difference struct {
	Probe  string   `json:"probe"`
	Kind   string   `json:"kind"` // added, removed, configuration_changed, observation_changed, unchanged
	Fields []string `json:"fields"`
}
type Comparison struct {
	Schema       string       `json:"schema"`
	BeforeSHA256 string       `json:"before_sha256"`
	AfterSHA256  string       `json:"after_sha256"`
	Differences  []Difference `json:"differences"`
	Limitations  []string     `json:"limitations"`
}

func matrixDigest(m Matrix) string { b, _ := json.Marshal(m); return Digest(b) }
func probeConfig(m Matrix, p Probe) any {
	var target Target
	var profile Profile
	var trust Trust
	for _, v := range m.Plan.Targets {
		if v.ID == p.TargetID {
			target = v
		}
	}
	for _, v := range m.Plan.Profiles {
		if v.ID == p.ProfileID {
			profile = v
		}
	}
	for _, v := range m.Plan.Trusts {
		if v.ID == p.TrustID {
			trust = v
		}
	}
	return struct {
		Target   Target
		Profile  Profile
		Trust    Trust
		Timeout  int
		Policy   string
		Observer *Observer
	}{target, profile, trust, m.Plan.TimeoutMillis, m.Plan.CryptoPolicy, m.Plan.Observer}
}

// Compare ignores timing jitter and certificate ordering within alternate paths.
// A changed configuration is never mislabeled as a deployment regression.
func Compare(before, after Matrix) (Comparison, error) {
	r := Comparison{Schema: "pqc.migration-diff.v1", BeforeSHA256: matrixDigest(before), AfterSHA256: matrixDigest(after), Differences: []Difference{}, Limitations: []string{"Changes are observations, not proof of cause; an inconclusive probe does not establish missing algorithm support", "System trust stores, DNS answers and peer path selection can change between probes"}}
	if err := before.Validate(); err != nil {
		return r, err
	}
	if err := after.Validate(); err != nil {
		return r, err
	}
	if !reflect.DeepEqual(before.Tool, after.Tool) {
		r.Limitations = append(r.Limitations, "Observer tool identity differs; results may reflect implementation changes")
	}
	left, right := map[string]Probe{}, map[string]Probe{}
	keys := map[string]bool{}
	for _, p := range before.Probes {
		left[probeKey(p)] = p
		keys[probeKey(p)] = true
	}
	for _, p := range after.Probes {
		right[probeKey(p)] = p
		keys[probeKey(p)] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, key := range sorted {
		a, aok := left[key]
		b, bok := right[key]
		d := Difference{Probe: key, Kind: "unchanged", Fields: []string{}}
		switch {
		case !aok:
			d.Kind = "added"
		case !bok:
			d.Kind = "removed"
		case !reflect.DeepEqual(probeConfig(before, a), probeConfig(after, b)):
			d.Kind = "configuration_changed"
		default:
			if a.Outcome != b.Outcome {
				d.Fields = append(d.Fields, "outcome")
			}
			if a.Report != nil && b.Report != nil {
				x, y := a.Report, b.Report
				pairs := []struct {
					name string
					a, b any
				}{{"observer", x.Observer, y.Observer}, {"handshake_signature", x.HandshakeSignature, y.HandshakeSignature}, {"authentication", pqc.EvaluateTLSAuthentication(*x), pqc.EvaluateTLSAuthentication(*y)}, {"key_exchange", x.KeyExchange, y.KeyExchange}, {"tls_version", x.TLSVersion, y.TLSVersion}, {"cipher_suite", x.CipherSuite, y.CipherSuite}, {"verified", x.Verified, y.Verified}, {"remote_address", x.RemoteAddress, y.RemoteAddress}, {"presented_certificates", certIDs(x.Certificates), certIDs(y.Certificates)}, {"verified_paths", pathIDs(x.VerifiedChains), pathIDs(y.VerifiedChains)}}
				for _, pair := range pairs {
					if !reflect.DeepEqual(pair.a, pair.b) {
						d.Fields = append(d.Fields, pair.name)
					}
				}
			}
			if len(d.Fields) > 0 {
				d.Kind = "observation_changed"
			}
		}
		r.Differences = append(r.Differences, d)
	}
	return r, nil
}
func certIDs(certs []pqc.TLSCertificate) []string {
	out := []string{}
	for _, c := range certs {
		out = append(out, c.FingerprintSHA256)
	}
	return out
}
func pathIDs(paths [][]pqc.TLSCertificate) []string {
	out := []string{}
	for _, p := range paths {
		b, _ := json.Marshal(certIDs(p))
		out = append(out, string(b))
	}
	sort.Strings(out)
	return out
}

type PolicyResult struct {
	ID      string                    `json:"id"`
	Status  string                    `json:"status"`
	Crypto  *pqc.CryptoAssessment     `json:"crypto,omitempty"`
	Browser *pqc.TLSBrowserAssessment `json:"browser,omitempty"`
}
type ImpactEntry struct {
	Probe       string       `json:"probe"`
	Criticality string       `json:"criticality,omitempty"`
	ObservedAt  time.Time    `json:"observed_at"`
	Fresh       bool         `json:"fresh"`
	Before      PolicyResult `json:"before"`
	After       PolicyResult `json:"after"`
	Actions     []string     `json:"actions"`
}
type Impact struct {
	Schema            string        `json:"schema"`
	ObservationSHA256 string        `json:"observation_sha256"`
	EvaluatedAt       time.Time     `json:"evaluated_at"`
	MaxAgeSeconds     int64         `json:"max_age_seconds"`
	Entries           []ImpactEntry `json:"entries"`
	Limitation        string        `json:"limitation"`
}

func resolveRule(id string) error {
	if id == pqc.TLSBrowserPolicyChromeP2562027 {
		return nil
	}
	_, err := pqc.ResolveCryptoPolicy(id)
	return err
}
func evaluateRule(p Probe, id string, now time.Time) PolicyResult {
	r := PolicyResult{ID: id, Status: "unknown"}
	if p.Report == nil {
		return r
	}
	if id == pqc.TLSBrowserPolicyChromeP2562027 {
		a := pqc.EvaluateTLSBrowserPolicy(*p.Report, now)
		r.Status = a.Status
		r.Browser = &a
	} else {
		a, _ := pqc.EvaluateTLSCryptoPolicy(*p.Report, id)
		r.Status = a.Status
		r.Crypto = &a
	}
	return r
}

// Reassess applies both rules to identical stored observations. Original report
// assessments are retained untouched. Freshness is separate from historical fit.
func Reassess(m Matrix, before, after string, now time.Time, maxAge int64) (Impact, error) {
	r := Impact{Schema: "pqc.policy-impact.v1", ObservationSHA256: matrixDigest(m), EvaluatedAt: now.UTC(), MaxAgeSeconds: maxAge, Entries: []ImpactEntry{}, Limitation: "Offline reassessment of historical observations only; status changes reflect rule interpretation, not a deployment change. Browser and cryptographic rules have different scopes."}
	if err := m.Validate(); err != nil {
		return r, err
	}
	if err := validateClock(now, maxAge); err != nil {
		return r, err
	}
	for _, id := range []string{before, after} {
		if err := resolveRule(id); err != nil {
			return r, err
		}
	}
	priorities := map[string]string{}
	for _, t := range m.Plan.Targets {
		priorities[t.ID] = t.Criticality
	}
	for _, p := range m.Probes {
		e := ImpactEntry{Probe: probeKey(p), Criticality: priorities[p.TargetID], ObservedAt: p.StartedAt, Fresh: fresh(p.StartedAt, now, maxAge), Before: evaluateRule(p, before, now), After: evaluateRule(p, after, now), Actions: []string{}}
		if !e.Fresh {
			e.Actions = append(e.Actions, "Rescan: observation is stale or future-dated")
		}
		if p.Outcome != "observed" {
			e.Actions = append(e.Actions, "Repeat an authorized diagnostic probe; the earlier failure did not identify its cause")
		}
		if e.After.Browser != nil {
			if e.After.Status == "fail" {
				e.Actions = append(e.Actions, "Obtain a replacement certificate path without P-256 CA keys before 2027-03-15; retest using the intended browser")
			}
			if e.After.Status == "unknown" {
				e.Actions = append(e.Actions, "Resolve missing or alternate-path evidence and test the intended browser trust configuration")
			}
		}
		if e.After.Crypto != nil {
			for _, f := range e.After.Crypto.Findings {
				if f.Status == "fail" || f.Status == "unknown" {
					e.Actions = append(e.Actions, fmt.Sprintf("%s: %s (%s)", f.Subject, f.Reason, f.Status))
				}
			}
		}
		r.Entries = append(r.Entries, e)
	}
	if !m.Complete {
		r.Limitation += " The input matrix is incomplete; unattempted probes have no assessment."
	}
	return r, nil
}
