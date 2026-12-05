package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/helsingin/pqc"
	"github.com/helsingin/pqc/migration"
)

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}
func readMatrix(path string) (migration.Matrix, error) {
	data, err := readBounded(path, migration.MaxDocumentBytes)
	if err != nil {
		return migration.Matrix{}, err
	}
	return migration.DecodeMatrix(data)
}
func (a *app) runMigration(args []string) int {
	if len(args) == 0 || args[0] == "help" {
		fmt.Fprintln(a.stderr, `Usage:
  pqc migration plan [--target HOST:PORT ...] [--profile ID:GROUP:VERSION ...] [--ca FILE] [--observer openssl --helper-sha256 HASH]
  pqc migration scan [--total-timeout 5m] [--openssl-helper FILE --openssl-sha256 HASH] plan.json
  pqc migration diff before.json after.json
  pqc migration impact --from POLICY --to POLICY [--max-age 24h] observations.json
  pqc migration gate --require-profile ID [--require-profile ID ...] [--require-hybrid] [--require-pq-authentication] [--max-age 24h] observations.json
  pqc migration cbom observations.json

Profiles: --profile ID:GROUP:1.2 or ID:GROUP:1.3 (repeatable; replaces defaults).
Groups: X25519, P-256, P-384, P-521, X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024.
PQ key exchange groups require TLS 1.3. Omitting --profile retains the four default probes.

All commands output JSON. A failed gate exits 3; malformed input/operation failure exits 1.
A scan records individual failures as inconclusive; use a gate to enforce deployment requirements.
System trust stores are not snapshotted. --ca builds an exclusive PEM-root profile.
Observations do not authorize a target: supply only endpoints you are permitted to probe.`)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	fs := a.flagSet("pqc migration " + args[0])
	switch args[0] {
	case "plan":
		var targets, profiles stringList
		fs.Var(&profiles, "profile", "explicit ID:GROUP:VERSION profile, e.g. pure:MLKEM1024:1.3 (repeatable; replaces defaults)")
		fs.Var(&targets, "target", "authorized endpoint (repeatable)")
		ca := fs.String("ca", "", "exclusive PEM trust roots")
		observer := fs.String("observer", "go", "go or openssl")
		helperHash := fs.String("helper-sha256", "", "pinned OpenSSL helper digest")
		var sigs stringList
		fs.Var(&sigs, "signature-algorithm", "offered handshake signature (repeatable)")
		timeout := fs.Duration("timeout", 10*time.Second, "per-probe timeout")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 || len(targets) == 0 {
			return a.fail(fmt.Errorf("plan requires --target"))
		}
		p := migration.Plan{Schema: migration.PlanSchema, TimeoutMillis: int(timeout.Milliseconds()), CryptoPolicy: pqc.CryptoPolicyPQC, Trusts: []migration.Trust{{ID: "system", Mode: "system"}}, Profiles: []migration.Profile{{ID: "hybrid-768", Group: "X25519MLKEM768", TLSVersion: "TLS 1.3"}, {ID: "hybrid-p256", Group: "SecP256r1MLKEM768", TLSVersion: "TLS 1.3"}, {ID: "hybrid-1024", Group: "SecP384r1MLKEM1024", TLSVersion: "TLS 1.3"}, {ID: "p384", Group: "P-384", TLSVersion: "TLS 1.3"}}}
		if len(profiles) > 0 {
			p.Profiles = nil
			for _, value := range profiles {
				parts := strings.Split(value, ":")
				if len(parts) != 3 || (parts[2] != "1.2" && parts[2] != "1.3") {
					return a.fail(fmt.Errorf("profile must be ID:GROUP:1.2 or ID:GROUP:1.3"))
				}
				p.Profiles = append(p.Profiles, migration.Profile{ID: parts[0], Group: parts[1], TLSVersion: "TLS " + parts[2]})
			}
		}
		if *observer == "openssl" {
			p.Observer = &migration.Observer{Backend: "openssl", HelperSHA256: *helperHash, SignatureAlgorithms: sigs}
		} else if *observer != "go" || *helperHash != "" || len(sigs) > 0 {
			return a.fail(fmt.Errorf("signature/helper settings require OpenSSL observer"))
		}
		for _, target := range targets {
			p.Targets = append(p.Targets, migration.Target{ID: target, Address: target})
		}
		if *ca != "" {
			data, err := readBounded(*ca, 1<<20)
			if err != nil {
				return a.fail(err)
			}
			p.Trusts = []migration.Trust{{ID: "pem", Mode: "pem", PEM: data}}
		}
		if err := p.Validate(); err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, p)
	case "scan":
		helper := fs.String("openssl-helper", "", "caller-trusted observer executable")
		hash := fs.String("openssl-sha256", "", "independently trusted observer SHA-256")
		total := fs.Duration("total-timeout", 5*time.Minute, "overall scan deadline (max 1h)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 || *total <= 0 || *total > time.Hour {
			return a.fail(fmt.Errorf("scan requires plan.json and a total timeout within 1h"))
		}
		data, err := readBounded(fs.Arg(0), migration.MaxDocumentBytes)
		if err != nil {
			return a.fail(err)
		}
		plan, err := migration.DecodePlan(data)
		if err != nil {
			return a.fail(err)
		}
		ctx, cancel := context.WithTimeout(a.ctx, *total)
		defer cancel()
		matrix, err := migration.ProbeMatrixWithRuntime(ctx, plan, migration.Runtime{OpenSSLHelper: *helper, OpenSSLHelperSHA256: *hash})
		if code := writeJSON(a.stdout, a.stderr, matrix); code != 0 {
			return code
		}
		if err != nil {
			return a.fail(err)
		}
		return 0
	case "diff":
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 2 {
			return a.fail(fmt.Errorf("diff requires before.json after.json"))
		}
		before, err := readMatrix(fs.Arg(0))
		if err != nil {
			return a.fail(err)
		}
		after, err := readMatrix(fs.Arg(1))
		if err != nil {
			return a.fail(err)
		}
		result, err := migration.Compare(before, after)
		if err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, result)
	case "impact":
		from := fs.String("from", "", "original pinned rule")
		to := fs.String("to", "", "new pinned rule")
		age := fs.Duration("max-age", 24*time.Hour, "observation freshness limit")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			return a.fail(fmt.Errorf("impact requires observations.json"))
		}
		m, err := readMatrix(fs.Arg(0))
		if err != nil {
			return a.fail(err)
		}
		result, err := migration.Reassess(m, *from, *to, time.Now().UTC(), int64(age.Seconds()))
		if err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, result)
	case "gate":
		var profiles stringList
		fs.Var(&profiles, "require-profile", "profile required across every target and trust input (repeatable)")
		hybrid := fs.Bool("require-hybrid", false, "require hybrid key establishment")
		auth := fs.Bool("require-pq-authentication", false, "require observed PQ handshake and verified PQ certificate path")
		verified := fs.Bool("require-verified", true, "require successful certificate verification")
		age := fs.Duration("max-age", 24*time.Hour, "observation freshness limit")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			return a.fail(fmt.Errorf("gate requires observations.json"))
		}
		m, err := readMatrix(fs.Arg(0))
		if err != nil {
			return a.fail(err)
		}
		result, err := migration.EvaluateGate(m, migration.Gate{RequirePQAuthentication: *auth, RequiredProfiles: profiles, RequireHybrid: *hybrid, RequireVerified: *verified, MaxAgeSeconds: int64(age.Seconds())}, time.Now().UTC())
		if err != nil {
			return a.fail(err)
		}
		if code := writeJSON(a.stdout, a.stderr, result); code != 0 {
			return code
		}
		if !result.Pass {
			return 3
		}
		return 0
	case "cbom":
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			return a.fail(fmt.Errorf("cbom requires observations.json"))
		}
		m, err := readMatrix(fs.Arg(0))
		if err != nil {
			return a.fail(err)
		}
		result, err := migration.ExportCBOM(m)
		if err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, result)
	default:
		return a.fail(fmt.Errorf("unknown migration command %q", strings.TrimSpace(args[0])))
	}
}
