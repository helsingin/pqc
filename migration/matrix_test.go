package migration

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/helsingin/pqc"
)

func matrixFixture(t *testing.T) Matrix {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}}
	server.StartTLS()
	t.Cleanup(server.Close)
	plan := Plan{Schema: PlanSchema, Targets: []Target{{ID: "service", Address: server.URL, Criticality: "high"}}, Profiles: []Profile{{"hybrid", "X25519MLKEM768", "TLS 1.3"}, {"fallback", "P-384", "TLS 1.3"}, {"legacy", "X25519", "TLS 1.3"}}, Trusts: []Trust{{ID: "fixture", Mode: "pem", PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}}, TimeoutMillis: 1000, CryptoPolicy: pqc.CryptoPolicyPQC}
	m, err := ProbeMatrix(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 0 {
		t.Fatal("probe sent application data")
	}
	return m
}
func cloneMatrix(t *testing.T, m Matrix) Matrix {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeMatrix(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func TestMatrixObservationGateAndCancellation(t *testing.T) {
	m := matrixFixture(t)
	if !m.Complete || len(m.Probes) != 3 || m.Probes[0].Outcome != "observed" || !m.Probes[0].Report.Verified || m.Probes[2].Outcome != "inconclusive" || m.Probes[2].Report != nil {
		t.Fatalf("unexpected probe outcomes: %+v", m.Probes)
	}
	gate := Gate{RequiredProfiles: []string{"hybrid"}, RequireVerified: true, RequireHybrid: true, MaxAgeSeconds: 3600}
	r, err := EvaluateGate(m, gate, time.Now())
	if err != nil || !r.Pass {
		t.Fatalf("hybrid gate: %+v %v", r, err)
	}
	for _, id := range []string{"fallback", "legacy"} {
		gate.RequiredProfiles = []string{id}
		r, err = EvaluateGate(m, gate, time.Now())
		if err != nil || r.Pass {
			t.Fatalf("weak/inconclusive gate: %+v %v", r, err)
		}
	}
	gate.RequiredProfiles = []string{"hybrid"}
	r, err = EvaluateGate(m, gate, time.Now().Add(2*time.Hour))
	if err != nil || r.Pass {
		t.Fatal("stale evidence passed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	partial, err := ProbeMatrix(ctx, m.Plan)
	if err == nil || partial.Complete || len(partial.Probes) != 0 {
		t.Fatal("cancelled scan continued")
	}
	if err := partial.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err = EvaluateGate(partial, gate, time.Now())
	if err != nil || r.Pass {
		t.Fatal("missing required probes passed")
	}
}
func TestStrictMatrixDecodingAndTrustInputs(t *testing.T) {
	m := matrixFixture(t)
	b, _ := json.Marshal(m)
	if _, err := DecodeMatrix(b); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{append([]byte(`{"schema":"duplicate",`), b[1:]...), []byte(strings.Replace(string(b), `"complete":true`, `"complete":true,"unknown":1`, 1)), []byte(`null`), append(b, []byte(`{}`)...)} {
		if _, err := DecodeMatrix(bad); err == nil {
			t.Fatal("ambiguous input accepted")
		}
	}
	p := m.Plan
	p.Trusts = append([]Trust(nil), p.Trusts...)
	p.Trusts[0].PEM = append(append([]byte(nil), p.Trusts[0].PEM...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a key")})...)
	if err := p.Validate(); err == nil {
		t.Fatal("private material allowed in exported trust plan")
	}
	for _, mutate := range []func(*Matrix){
		func(m *Matrix) { m.Probes = append(m.Probes, m.Probes[0]) },
		func(m *Matrix) { m.Probes = m.Probes[:1] },
		func(m *Matrix) { m.Probes[0].Report.KeyExchange = "X25519" },
		func(m *Matrix) { m.Probes[0].Report.VerifiedChains = nil },
		func(m *Matrix) { m.Probes[0].Report.VerifiedChains[0] = nil },
		func(m *Matrix) { m.Probes[0].Report.VerifiedChains[0][0].FingerprintSHA256 = "other" },
		func(m *Matrix) { m.Probes[0].Report.Leaf = nil },
		func(m *Matrix) { m.Probes[0].Report.OfferedKeyExchanges = []string{"X25519"} },
		func(m *Matrix) { m.Probes[0].Report.VerificationMode = pqc.TLSVerificationSkipped },
		func(m *Matrix) { m.TrustIdentities[0].SHA256 = "bad" },
	} {
		copy := cloneMatrix(t, m)
		mutate(&copy)
		if err := copy.Validate(); err == nil {
			t.Fatal("contradictory evidence accepted")
		}
	}
}
func TestComparisonsAndPolicyImpact(t *testing.T) {
	before := matrixFixture(t)
	after := cloneMatrix(t, before)
	after.Probes[0].DurationMillis++
	diff, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range diff.Differences {
		if d.Kind != "unchanged" {
			t.Fatal("timing jitter treated as deployment change")
		}
	}
	after.Plan.Targets[0].DialAddress = "127.0.0.1:443"
	diff, err = Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range diff.Differences {
		if d.Kind != "configuration_changed" {
			t.Fatal("configuration change conflated")
		}
	}
	after = cloneMatrix(t, before)
	after.Probes[0].Report.RemoteAddress = "127.0.0.2:443"
	diff, err = Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range diff.Differences {
		if d.Kind == "observation_changed" {
			found = true
		}
	}
	if !found {
		t.Fatal("changed endpoint missed")
	}
	oldDigest := matrixDigest(before)
	impact, err := Reassess(before, pqc.CryptoPolicyPQC, pqc.TLSBrowserPolicyChromeP2562027, time.Now().Add(48*time.Hour), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if matrixDigest(before) != oldDigest {
		t.Fatal("reassessment rewrote original evidence")
	}
	for _, entry := range impact.Entries {
		if entry.Fresh || len(entry.Actions) == 0 || entry.Criticality != "high" {
			t.Fatal("staleness/criticality omitted")
		}
	}
	if _, err := Reassess(before, "latest", pqc.CryptoPolicyPQC, time.Now(), 3600); err == nil {
		t.Fatal("floating rule accepted")
	}
}
func TestCBOMReferencesAndSchemaFixture(t *testing.T) {
	m := matrixFixture(t)
	b, err := ExportCBOM(m)
	if err != nil {
		t.Fatal(err)
	}
	refs := map[string]bool{}
	for _, c := range b.Components {
		if refs[c.Ref] {
			t.Fatal("duplicate component")
		}
		refs[c.Ref] = true
	}
	for _, s := range b.Services {
		refs[s.Ref] = true
	}
	for _, d := range b.Dependencies {
		if !refs[d.Ref] {
			t.Fatal("missing source reference")
		}
		for _, ref := range d.DependsOn {
			if !refs[ref] {
				t.Fatal("dangling dependency")
			}
		}
	}
	failedRef := ref("probe", probeKey(m.Probes[2]))
	for _, d := range b.Dependencies {
		if d.Ref == failedRef {
			t.Fatal("algorithm support inferred from failed probe")
		}
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if path := os.Getenv("PQC_CBOM_FIXTURE_OUT"); path != "" {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
func fuzzPlan() Plan {
	return Plan{Schema: PlanSchema, Targets: []Target{{ID: "endpoint", Address: "example.test:443"}}, Profiles: []Profile{{"hybrid", "X25519MLKEM768", "TLS 1.3"}}, Trusts: []Trust{{ID: "system", Mode: "system"}}, TimeoutMillis: 1000, CryptoPolicy: pqc.CryptoPolicyPQC}
}
func FuzzDecodePlan(f *testing.F) {
	seed, _ := json.Marshal(fuzzPlan())
	f.Add(seed)
	f.Add([]byte(`{"schema":"pqc.probe-plan.v1"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := DecodePlan(b)
		if err == nil {
			encoded, e := json.Marshal(p)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = DecodePlan(encoded); e != nil {
				t.Fatal(e)
			}
		}
	})
}
func FuzzDecodeMatrix(f *testing.F) {
	plan := fuzzPlan()
	_, identity, _ := trustPool(plan.Trusts[0])
	at := time.Unix(1796342400, 0).UTC()
	seed, _ := json.Marshal(Matrix{Schema: MatrixSchema, Tool: ToolIdentity(), Plan: plan, TrustIdentities: []TrustIdentity{identity}, StartedAt: at, FinishedAt: at, Probes: []Probe{}})
	f.Add(seed)
	f.Add([]byte(`{"schema":"pqc.probe-matrix.v1"}`))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = DecodeMatrix(b) })
}

func TestLegacyMatricesCannotClaimPQAuthentication(t *testing.T) {
	m := matrixFixture(t)
	m.Schema = LegacyMatrixSchema
	m.Plan.Schema = LegacyPlanSchema
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	old, err := DecodeMatrix(b)
	if err != nil {
		t.Fatal(err)
	}
	gate := Gate{RequiredProfiles: []string{"hybrid"}, RequirePQAuthentication: true, MaxAgeSeconds: 3600}
	result, err := EvaluateGate(old, gate, time.Now())
	if err != nil || result.Pass {
		t.Fatalf("legacy unknown authentication passed: %+v %v", result, err)
	}
	m.Probes[0].Report.HandshakeSignature = "mldsa65"
	if m.Validate() == nil {
		t.Fatal("Go observer accepted invented handshake")
	}
	m = matrixFixture(t)
	m.Schema = "pqc.probe-matrix.v999"
	if m.Validate() == nil {
		t.Fatal("future schema accepted")
	}
	m = matrixFixture(t)
	m.Plan.Observer = &Observer{Backend: "openssl", HelperSHA256: strings.Repeat("a", 64)}
	if _, err := ProbeMatrix(context.Background(), m.Plan); err == nil {
		t.Fatal("plan authorized executing helper without caller runtime trust")
	}
}

func TestObserverAuthenticationClaimsAreRecomputed(t *testing.T) {
	m := matrixFixture(t)
	hash := strings.Repeat("a", 64)
	m.Plan.Observer = &Observer{Backend: "openssl", HelperSHA256: hash}
	for i := range m.Probes {
		r := m.Probes[i].Report
		if r == nil {
			continue
		}
		r.Observer = &pqc.TLSObserver{Backend: "openssl", Version: "fixture", HelperSHA256: hash}
		r.HandshakeSignature = "ecdsa_secp256r1_sha256"
		auth := pqc.EvaluateTLSAuthentication(*r)
		r.Authentication = &auth
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	before := cloneMatrix(t, m)
	m.Probes[0].Report.Authentication.Status = "post_quantum"
	if m.Validate() == nil {
		t.Fatal("invented PQ authentication accepted")
	}
	m = cloneMatrix(t, before)
	m.Probes[0].Report.Observer.HelperSHA256 = strings.Repeat("b", 64)
	if m.Validate() == nil {
		t.Fatal("wrong observer provenance accepted")
	}
	m = cloneMatrix(t, before)
	m.Probes[0].Report.SessionResumed = true
	if m.Validate() == nil {
		t.Fatal("resumed connection accepted")
	}
	m = cloneMatrix(t, before)
	m.Probes[0].Report.HandshakeSignature = "future-scheme"
	auth := pqc.EvaluateTLSAuthentication(*m.Probes[0].Report)
	m.Probes[0].Report.Authentication = &auth
	diff, err := Compare(before, m)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range diff.Differences {
		for _, f := range d.Fields {
			if f == "handshake_signature" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("signature change omitted")
	}
}
