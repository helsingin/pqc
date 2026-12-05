package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/helsingin/pqc"
	"github.com/helsingin/pqc/migration"
)

func TestExplicitProbeCLIProfiles(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP384, tls.X25519MLKEM768, tls.MLKEM1024}}
	s.StartTLS()
	defer s.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"inspect", "readiness"} {
		for _, tc := range []struct {
			group, version, reported string
			hybrid                   bool
		}{
			{"P-384", "1.2", "CurveP384", false},
			{"X25519MLKEM768", "1.3", "X25519MLKEM768", true},
			{"MLKEM1024", "1.3", "MLKEM1024", false},
		} {
			t.Run(command+"/"+tc.group, func(t *testing.T) {
				var out bytes.Buffer
				runOKWithOutput(t, nil, &out, "tls", command, "--json", "--ca", ca, "--group", tc.group, "--tls-version", tc.version, s.URL)
				var r pqc.TLSReport
				if err := json.Unmarshal(out.Bytes(), &r); err != nil {
					t.Fatal(err)
				}
				if !r.Verified || r.KeyExchange != tc.reported || r.TLSVersion != "TLS "+tc.version || r.HybridPQCKeyExchange != tc.hybrid || len(r.OfferedKeyExchanges) != 1 || r.OfferedKeyExchanges[0] != tc.reported {
					t.Fatalf("unexpected probe: %+v", r)
				}
			})
		}
	}
	var out bytes.Buffer
	runOKWithOutput(t, nil, &out, "migration", "plan", "--target", s.URL, "--ca", ca,
		"--profile", "legacy:P-384:1.2", "--profile", "hybrid:X25519MLKEM768:1.3", "--profile", "pure:MLKEM1024:1.3")
	plan := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(plan, out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	runOKWithOutput(t, nil, &out, "migration", "scan", plan)
	m, err := migration.DecodeMatrix(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Probes) != 3 || !m.Complete {
		t.Fatalf("unexpected matrix: %+v", m)
	}
	for _, p := range m.Probes {
		if p.Outcome != "observed" || !p.Report.Verified {
			t.Fatalf("missing observation: %+v", p)
		}
	}
	matrix := filepath.Join(dir, "matrix.json")
	if err := os.WriteFile(matrix, out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	runOK(t, nil, "migration", "gate", "--require-profile", "pure", matrix)
	for _, flags := range [][]string{{"--require-hybrid"}, {"--require-pq-authentication"}} {
		var stdout, stderr bytes.Buffer
		args := append([]string{"migration", "gate", "--require-profile", "pure"}, flags...)
		if code := run(append(args, matrix), nil, &stdout, &stderr); code != 3 {
			t.Fatalf("gate incorrectly passed: %d %s", code, stderr.String())
		}
	}
	runOK(t, nil, "migration", "diff", matrix, matrix)
	runOK(t, nil, "migration", "impact", "--from", "pqc-v1", "--to", "cnsa2-2026-v1", matrix)
	out.Reset()
	runOKWithOutput(t, nil, &out, "migration", "cbom", matrix)
	var bom migration.CBOM
	if err := json.Unmarshal(out.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, component := range bom.Components {
		if component.Name == "MLKEM1024" {
			found = true
			if component.Crypto["algorithmProperties"].(map[string]any)["primitive"] != "kem" {
				t.Fatal("standalone ML-KEM not classified as a KEM")
			}
		}
	}
	if !found {
		t.Fatal("CBOM missing standalone key exchange")
	}
	if path := os.Getenv("PQC_GO127_CBOM_FIXTURE_OUT"); path != "" {
		if err := os.WriteFile(path, out.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 0 {
		t.Fatal("probe sent application requests")
	}
}

func TestExplicitProbeCLIRejectsInvalidProfiles(t *testing.T) {
	for _, command := range []string{"inspect", "readiness"} {
		for _, flags := range [][]string{
			{"--group", "unknown"}, {"--group", "MLKEM1024", "--tls-version", "1.2"},
			{"--group", "MLKEM1024", "--pqc=true"}, {"--group", "P-384", "--group", "P-384"}, {"--tls-version", "1.1"},
		} {
			var out, stderr bytes.Buffer
			args := append([]string{"tls", command}, flags...)
			if code := run(append(args, "unresolved.invalid:443"), nil, &out, &stderr); code == 0 || out.Len() != 0 {
				t.Fatalf("invalid probe accepted: %v", args)
			}
			if strings.Contains(stderr.String(), "lookup") {
				t.Fatal("invalid options reached network")
			}
		}
	}
	for _, profile := range []string{"pure:MLKEM1024:1.2", "pure:unknown:1.3", "pure:MLKEM1024", "pure:MLKEM1024:1.1", ":MLKEM1024:1.3"} {
		var out, stderr bytes.Buffer
		if code := run([]string{"migration", "plan", "--target", "unresolved.invalid:443", "--profile", profile}, nil, &out, &stderr); code == 0 || out.Len() != 0 {
			t.Fatalf("invalid plan accepted: %s", profile)
		}
	}
}
