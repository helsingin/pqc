// Package migration builds reproducible observations and offline assessments.
// It does not own destination authorization, scheduling, key custody or issuance.
package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/helsingin/pqc"
	"github.com/helsingin/pqc/internal/strictjson"
)

const PlanSchema = "pqc.probe-plan.v2"
const LegacyPlanSchema = "pqc.probe-plan.v1"
const MatrixSchema = "pqc.probe-matrix.v2"
const LegacyMatrixSchema = "pqc.probe-matrix.v1"
const MaxDocumentBytes = 32 << 20
const MaxProbes = 256

type Target struct {
	ID          string `json:"id"`
	Address     string `json:"address"`
	ServerName  string `json:"server_name,omitempty"`
	DialAddress string `json:"dial_address,omitempty"`
	Criticality string `json:"criticality,omitempty"` // application supplied, never inferred
}
type Profile struct {
	ID         string `json:"id"`
	Group      string `json:"group"`
	TLSVersion string `json:"tls_version"`
}
type Trust struct {
	ID   string `json:"id"`
	Mode string `json:"mode"` // system or pem; PEM roots are exclusive
	PEM  []byte `json:"pem,omitempty"`
}

// Observer selects a pinned optional TLS implementation. Executable paths and
// independently trusted digests are runtime inputs, never executed from a plan.
type Observer struct {
	Backend             string   `json:"backend"`
	HelperSHA256        string   `json:"helper_sha256"`
	SignatureAlgorithms []string `json:"signature_algorithms,omitempty"`
}
type Runtime struct {
	OpenSSLHelper       string
	OpenSSLHelperSHA256 string
}
type Plan struct {
	Observer      *Observer `json:"observer,omitempty"`
	Schema        string    `json:"schema"`
	Targets       []Target  `json:"targets"`
	Profiles      []Profile `json:"profiles"`
	Trusts        []Trust   `json:"trusts"`
	TimeoutMillis int       `json:"timeout_ms"`
	CryptoPolicy  string    `json:"crypto_policy"`
}
type Tool struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Revision  string `json:"revision,omitempty"`
	Modified  bool   `json:"modified"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}
type TrustIdentity struct {
	ID         string `json:"id"`
	Mode       string `json:"mode"`
	SHA256     string `json:"sha256,omitempty"`
	Limitation string `json:"limitation,omitempty"`
}
type Probe struct {
	TargetID       string         `json:"target_id"`
	ProfileID      string         `json:"profile_id"`
	TrustID        string         `json:"trust_id"`
	StartedAt      time.Time      `json:"started_at"`
	DurationMillis int64          `json:"duration_ms"`
	Outcome        string         `json:"outcome"` // observed or inconclusive
	Error          string         `json:"error,omitempty"`
	Report         *pqc.TLSReport `json:"report,omitempty"`
}
type Matrix struct {
	Schema          string          `json:"schema"`
	Tool            Tool            `json:"tool"`
	Plan            Plan            `json:"plan"`
	TrustIdentities []TrustIdentity `json:"trust_identities"`
	StartedAt       time.Time       `json:"started_at"`
	FinishedAt      time.Time       `json:"finished_at"`
	Complete        bool            `json:"complete"`
	Probes          []Probe         `json:"probes"`
}

func ToolIdentity() Tool {
	t := Tool{Name: "pqc", Version: "development", GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
	if b, ok := debug.ReadBuildInfo(); ok {
		if b.Main.Version != "" {
			t.Version = b.Main.Version
		}
		for _, s := range b.Settings {
			switch s.Key {
			case "vcs.revision":
				t.Revision = s.Value
			case "vcs.modified":
				t.Modified = s.Value == "true"
			}
		}
	}
	return t
}
func Digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func DecodePlan(data []byte) (Plan, error) {
	var p Plan
	if len(data) > MaxDocumentBytes {
		return p, fmt.Errorf("migration: plan exceeds size limit")
	}
	if err := strictjson.Decode(data, &p, true); err != nil {
		return p, err
	}
	return p, p.Validate()
}
func DecodeMatrix(data []byte) (Matrix, error) {
	var m Matrix
	if len(data) > MaxDocumentBytes {
		return m, fmt.Errorf("migration: matrix exceeds size limit")
	}
	if err := strictjson.Decode(data, &m, true); err != nil {
		return m, err
	}
	return m, m.Validate()
}
func Group(name string) (tls.CurveID, error) {
	switch name {
	case "X25519MLKEM768":
		return tls.X25519MLKEM768, nil
	case "SecP256r1MLKEM768":
		return tls.SecP256r1MLKEM768, nil
	case "SecP384r1MLKEM1024":
		return tls.SecP384r1MLKEM1024, nil
	case "MLKEM1024":
		return tls.MLKEM1024, nil
	case "X25519":
		return tls.X25519, nil
	case "P-256":
		return tls.CurveP256, nil
	case "P-384":
		return tls.CurveP384, nil
	case "P-521":
		return tls.CurveP521, nil
	}
	return 0, fmt.Errorf("migration: unsupported probe group %q", name)
}
func version(s string) (uint16, error) {
	switch s {
	case "TLS 1.2":
		return tls.VersionTLS12, nil
	case "TLS 1.3":
		return tls.VersionTLS13, nil
	}
	return 0, fmt.Errorf("migration: unsupported TLS version %q", s)
}
func hybrid(g tls.CurveID) bool {
	return g == tls.X25519MLKEM768 || g == tls.SecP256r1MLKEM768 || g == tls.SecP384r1MLKEM1024
}
func unique(ids []string) error {
	seen := map[string]bool{}
	for _, id := range ids {
		if strings.TrimSpace(id) == "" || len(id) > 128 || strings.ContainsAny(id, "\x00\r\n") || seen[id] {
			return fmt.Errorf("migration: invalid or duplicate ID %q", id)
		}
		seen[id] = true
	}
	return nil
}
func (p Plan) Validate() error {
	if p.Schema != PlanSchema && p.Schema != LegacyPlanSchema {
		return fmt.Errorf("migration: unknown plan schema")
	}
	if p.Observer != nil {
		if p.Schema == LegacyPlanSchema || p.Observer.Backend != "openssl" {
			return fmt.Errorf("migration: OpenSSL observer requires a v2 plan")
		}
		hash, err := hex.DecodeString(p.Observer.HelperSHA256)
		if err != nil || len(hash) != 32 || p.Observer.HelperSHA256 != strings.ToLower(p.Observer.HelperSHA256) {
			return fmt.Errorf("migration: observer requires lowercase SHA-256")
		}
		if len(p.Observer.SignatureAlgorithms) > 16 {
			return fmt.Errorf("migration: too many signature schemes")
		}
		for _, sig := range p.Observer.SignatureAlgorithms {
			if len(sig) > 64 || sig == "" || strings.ContainsAny(sig, ":\x00\r\n ") {
				return fmt.Errorf("migration: invalid signature scheme")
			}
		}
	}
	if len(p.Targets) == 0 || len(p.Targets) > 64 || len(p.Profiles) == 0 || len(p.Profiles) > 16 || len(p.Trusts) == 0 || len(p.Trusts) > 8 || len(p.Targets)*len(p.Profiles)*len(p.Trusts) > MaxProbes {
		return fmt.Errorf("migration: plan must contain 1..%d probes", MaxProbes)
	}
	if p.TimeoutMillis < 1 || p.TimeoutMillis > 60000 {
		return fmt.Errorf("migration: timeout must be 1..60000 ms")
	}
	if _, err := pqc.ResolveCryptoPolicy(p.CryptoPolicy); err != nil {
		return err
	}
	var ids []string
	for _, t := range p.Targets {
		ids = append(ids, t.ID)
		if t.Address == "" || len(t.Address) > 2048 || len(t.ServerName) > 253 || len(t.DialAddress) > 256 || len(t.Criticality) > 128 {
			return fmt.Errorf("migration: invalid target")
		}
	}
	if err := unique(ids); err != nil {
		return err
	}
	ids = nil
	for _, v := range p.Profiles {
		ids = append(ids, v.ID)
		g, err := Group(v.Group)
		if err != nil {
			return err
		}
		tlsv, err := version(v.TLSVersion)
		if err != nil {
			return err
		}
		if tlsv == tls.VersionTLS12 && (hybrid(g) || g == tls.MLKEM1024) {
			return fmt.Errorf("migration: PQ key exchange group requires TLS 1.3")
		}
	}
	if err := unique(ids); err != nil {
		return err
	}
	ids = nil
	for _, t := range p.Trusts {
		ids = append(ids, t.ID)
		if _, _, err := trustPool(t); err != nil {
			return err
		}
	}
	return unique(ids)
}
func trustPool(t Trust) (*x509.CertPool, TrustIdentity, error) {
	identity := TrustIdentity{ID: t.ID, Mode: t.Mode}
	switch t.Mode {
	case "system":
		if len(t.PEM) > 0 {
			return nil, identity, fmt.Errorf("migration: system trust cannot include PEM")
		}
		identity.Limitation = "System trust-store contents are not snapshotted; OS state and local path building may differ across runs"
		return nil, identity, nil
	case "pem":
		if len(t.PEM) == 0 || len(t.PEM) > 1<<20 {
			return nil, identity, fmt.Errorf("migration: PEM roots required (max 1 MiB)")
		}
		pool := x509.NewCertPool()
		remaining := bytes.TrimSpace(t.PEM)
		count := 0
		for len(remaining) > 0 {
			if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
				return nil, identity, fmt.Errorf("migration: trust input must contain only public CERTIFICATE PEM blocks")
			}
			block, rest := pem.Decode(remaining)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, identity, fmt.Errorf("migration: malformed certificate PEM")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, identity, fmt.Errorf("migration: invalid root certificate: %w", err)
			}
			pool.AddCert(cert)
			count++
			if count > 512 {
				return nil, identity, fmt.Errorf("migration: too many roots")
			}
			remaining = bytes.TrimSpace(rest)
		}
		if count == 0 {
			return nil, identity, fmt.Errorf("migration: no roots in PEM input")
		}
		identity.SHA256 = Digest(t.PEM)
		return pool, identity, nil
	default:
		return nil, identity, fmt.Errorf("migration: unsupported trust mode %q", t.Mode)
	}
}

// ProbeMatrix uses one fresh connection per explicit profile. Errors are recorded,
// never interpreted as proof of unsupported algorithms. There are no retries or
// application requests. Callers authorize targets and provide an overall deadline.
func ProbeMatrix(ctx context.Context, p Plan) (Matrix, error) {
	return ProbeMatrixWithRuntime(ctx, p, Runtime{})
}
func ProbeMatrixWithRuntime(ctx context.Context, p Plan, runtime Runtime) (Matrix, error) {
	m := Matrix{Schema: MatrixSchema, Tool: ToolIdentity(), Plan: p, StartedAt: time.Now().UTC(), Probes: []Probe{}}
	if ctx == nil {
		return m, fmt.Errorf("migration: context required")
	}
	if err := p.Validate(); err != nil {
		return m, err
	}
	if p.Observer != nil && (runtime.OpenSSLHelper == "" || runtime.OpenSSLHelperSHA256 != p.Observer.HelperSHA256) {
		return m, fmt.Errorf("migration: supply an independently trusted helper path and matching SHA-256")
	}
	if p.Observer == nil && (runtime.OpenSSLHelper != "" || runtime.OpenSSLHelperSHA256 != "") {
		return m, fmt.Errorf("migration: helper supplied for a Go plan")
	}
	pools := make([]*x509.CertPool, len(p.Trusts))
	for i, t := range p.Trusts {
		pool, id, err := trustPool(t)
		if err != nil {
			return m, err
		}
		pools[i] = pool
		m.TrustIdentities = append(m.TrustIdentities, id)
	}
	for _, target := range p.Targets {
		for _, profile := range p.Profiles {
			for ti, trust := range p.Trusts {
				if err := ctx.Err(); err != nil {
					m.FinishedAt = time.Now().UTC()
					return m, err
				}
				group, _ := Group(profile.Group)
				ver, _ := version(profile.TLSVersion)
				probe := Probe{TargetID: target.ID, ProfileID: profile.ID, TrustID: trust.ID, StartedAt: time.Now().UTC(), Outcome: "inconclusive"}
				options := pqc.TLSInspectOptions{ServerName: target.ServerName, DialAddress: target.DialAddress, Timeout: time.Duration(p.TimeoutMillis) * time.Millisecond, RootCAs: pools[ti], CurvePreferences: []tls.CurveID{group}, MinVersion: ver, MaxVersion: ver, CryptoPolicy: p.CryptoPolicy}
				if p.Observer != nil {
					options.RootCAs = nil
					options.OpenSSL = &pqc.OpenSSLInspectOptions{HelperPath: runtime.OpenSSLHelper, HelperSHA256: runtime.OpenSSLHelperSHA256, RootPEM: trust.PEM, SignatureAlgorithms: p.Observer.SignatureAlgorithms}
				}
				report, err := pqc.InspectTLS(ctx, target.Address, options)
				probe.DurationMillis = time.Since(probe.StartedAt).Milliseconds()
				if err != nil {
					probe.Error = err.Error()
				} else {
					probe.Outcome = "observed"
					probe.Report = &report
				}
				m.Probes = append(m.Probes, probe)
			}
		}
	}
	m.FinishedAt = time.Now().UTC()
	m.Complete = true
	return m, nil
}
func probeKey(p Probe) string {
	b, _ := json.Marshal([]string{p.TargetID, p.ProfileID, p.TrustID})
	return string(b)
}
func (m Matrix) Validate() error {
	if m.Schema != MatrixSchema && m.Schema != LegacyMatrixSchema {
		return fmt.Errorf("migration: unknown matrix schema")
	}
	if err := m.Plan.Validate(); err != nil {
		return err
	}
	if m.Schema == LegacyMatrixSchema && (m.Plan.Schema != LegacyPlanSchema || m.Plan.Observer != nil) {
		return fmt.Errorf("migration: v1 matrix cannot contain v2 observation settings")
	}
	if m.StartedAt.IsZero() || m.FinishedAt.Before(m.StartedAt) || len(m.Probes) > MaxProbes {
		return fmt.Errorf("migration: invalid observation interval/count")
	}
	if len(m.TrustIdentities) != len(m.Plan.Trusts) {
		return fmt.Errorf("migration: missing trust provenance")
	}
	for i, t := range m.Plan.Trusts {
		_, id, err := trustPool(t)
		if err != nil || m.TrustIdentities[i] != id {
			return fmt.Errorf("migration: inconsistent trust provenance")
		}
	}
	expected := map[string]Profile{}
	for _, t := range m.Plan.Targets {
		for _, p := range m.Plan.Profiles {
			for _, tr := range m.Plan.Trusts {
				expected[probeKey(Probe{TargetID: t.ID, ProfileID: p.ID, TrustID: tr.ID})] = p
			}
		}
	}
	seen := map[string]bool{}
	for _, p := range m.Probes {
		key := probeKey(p)
		profile, ok := expected[key]
		if !ok || seen[key] {
			return fmt.Errorf("migration: unknown or duplicate probe")
		}
		seen[key] = true
		if p.StartedAt.Before(m.StartedAt) || p.StartedAt.After(m.FinishedAt) || p.DurationMillis < 0 {
			return fmt.Errorf("migration: invalid probe time")
		}
		switch p.Outcome {
		case "inconclusive":
			if p.Error == "" || p.Report != nil {
				return fmt.Errorf("migration: malformed inconclusive probe")
			}
		case "observed":
			if p.Error != "" || p.Report == nil {
				return fmt.Errorf("migration: missing observed report")
			}
			if m.Plan.Observer == nil {
				if p.Report.Observer != nil || p.Report.HandshakeSignature != "" || p.Report.Authentication != nil || p.Report.SessionResumed {
					return fmt.Errorf("migration: Go observation cannot claim OpenSSL authentication")
				}
			} else {
				o := p.Report.Observer
				if o == nil || o.Backend != "openssl" || o.Version == "" || o.HelperSHA256 != m.Plan.Observer.HelperSHA256 || p.Report.SessionResumed || p.Report.Authentication == nil || !reflect.DeepEqual(*p.Report.Authentication, pqc.EvaluateTLSAuthentication(*p.Report)) {
					return fmt.Errorf("migration: inconsistent authentication/provenance")
				}
				if len(m.Plan.Observer.SignatureAlgorithms) > 0 {
					found := false
					for _, sig := range m.Plan.Observer.SignatureAlgorithms {
						found = found || sig == p.Report.HandshakeSignature
					}
					if !found {
						return fmt.Errorf("migration: signature scheme was not offered")
					}
				}
			}
			if p.Report.InspectedAt.Before(p.StartedAt) || p.Report.InspectedAt.After(m.FinishedAt) {
				return fmt.Errorf("migration: report timestamp outside probe interval")
			}
			if p.Report.Verified && (p.Report.VerificationError != "" || len(p.Report.VerifiedChains) == 0) {
				return fmt.Errorf("migration: verified report has missing/contradictory trust evidence")
			}
			if p.Report.Leaf == nil || len(p.Report.Certificates) == 0 || p.Report.CertificateCount != len(p.Report.Certificates) || p.Report.Leaf.FingerprintSHA256 == "" || p.Report.Leaf.FingerprintSHA256 != p.Report.Certificates[0].FingerprintSHA256 {
				return fmt.Errorf("migration: missing or inconsistent presented leaf")
			}
			for _, path := range p.Report.VerifiedChains {
				if len(path) == 0 || path[0].FingerprintSHA256 != p.Report.Leaf.FingerprintSHA256 {
					return fmt.Errorf("migration: verified path does not match presented leaf")
				}
			}
			if !p.Report.Verified && len(p.Report.VerifiedChains) > 0 {
				return fmt.Errorf("migration: unverified report contains verified paths")
			}
			for _, trust := range m.Plan.Trusts {
				if trust.ID == p.TrustID {
					mode := pqc.TLSVerificationSystem
					if trust.Mode == "pem" {
						mode = pqc.TLSVerificationCustom
					}
					if p.Report.VerificationMode != mode {
						return fmt.Errorf("migration: verification mode contradicts trust input")
					}
				}
			}
			group, _ := Group(profile.Group)
			if p.Report.MinTLSVersion != profile.TLSVersion || p.Report.MaxTLSVersion != profile.TLSVersion || len(p.Report.OfferedKeyExchanges) != 1 || p.Report.OfferedKeyExchanges[0] != group.String() {
				return fmt.Errorf("migration: offered parameters contradict explicit profile")
			}
			if p.Report.TLSVersion != profile.TLSVersion || p.Report.KeyExchange != group.String() || p.Report.HybridPQCKeyExchange != hybrid(group) {
				return fmt.Errorf("migration: observation contradicts explicit profile")
			}
		default:
			return fmt.Errorf("migration: unknown probe outcome")
		}
	}
	if m.Complete && len(seen) != len(expected) {
		return fmt.Errorf("migration: complete matrix has missing probes")
	}
	return nil
}
