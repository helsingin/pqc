package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/helsingin/pqc/evidence"
	"github.com/helsingin/pqc/migration"
)

func TestMigrationCLIAndDiverseEvidence(t *testing.T) {
	dir := t.TempDir()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	save := func(name string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		runOKWithOutput(t, nil, &out, args...)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, out.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	plan := save("plan.json", "migration", "plan", "--target", server.URL, "--ca", ca)
	matrix := save("matrix.json", "migration", "scan", plan)
	data, err := os.ReadFile(matrix)
	if err != nil {
		t.Fatal(err)
	}
	m, err := migration.DecodeMatrix(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Probes) != 4 {
		t.Fatal("missing probes")
	}
	save("gate.json", "migration", "gate", "--require-profile", "hybrid-768", "--require-hybrid", matrix)
	var out, stderr bytes.Buffer
	if code := run([]string{"migration", "gate", "--require-profile", "p384", "--require-hybrid", matrix}, nil, &out, &stderr); code != 3 {
		t.Fatalf("gate exit=%d: %s", code, stderr.String())
	}
	save("diff.json", "migration", "diff", matrix, matrix)
	save("impact.json", "migration", "impact", "--from", "pqc-v1", "--to", "chrome-p256-ca-2027-v1", matrix)
	save("cbom.json", "migration", "cbom", matrix)
	store := filepath.Join(dir, "keys")
	runOK(t, nil, "keys", "create", "--store", store, "--id", "lattice", "--type", "ml-dsa-65")
	runOK(t, nil, "keys", "create", "--store", store, "--id", "hash", "--type", "slh-dsa-sha2-192s")
	pub1 := save("lattice.json", "keys", "public", "--store", store, "--id", "lattice")
	pub2 := save("hash.json", "keys", "public", "--store", store, "--id", "hash")
	now := time.Now().UTC()
	policy := save("policy.json", "evidence", "policy", "--id", "migration-review", "--purpose", "deployment-observation", "--context", "test-service", "--not-before", now.Add(-time.Hour).Format(time.RFC3339), "--not-after", now.Add(time.Hour).Format(time.RFC3339), "--public-key", pub1, "--public-key", pub2)
	signed := save("evidence.json", "evidence", "sign", "--store", store, "--policy", policy, "--payload", matrix)
	verify := []string{"evidence", "verify", "--policy", policy, "--payload", matrix, "--public-key", pub1, "--public-key", pub2, signed}
	// Verification must require no private store and must not consult PQC_REMOTE.
	t.Setenv("PQC_REMOTE", "http://127.0.0.1:1")
	save("verified.json", verify...)
	inspected := save("inspection.json", "evidence", "inspect", signed)
	raw, _ := os.ReadFile(inspected)
	if !strings.Contains(string(raw), `"authenticated": false`) {
		t.Fatal("inspection claimed authentication")
	}
	raw, _ = os.ReadFile(signed)
	document, err := evidence.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	document.Signatures = document.Signatures[:1]
	stripped, _ := json.Marshal(document)
	if err := os.WriteFile(signed, stripped, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	stderr.Reset()
	if code := run(verify, nil, &out, &stderr); code == 0 || out.Len() != 0 {
		t.Fatal("stripped signature verified")
	}
	if err := os.WriteFile(signed, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(matrix, append(data, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	stderr.Reset()
	if code := run(verify, nil, &out, &stderr); code == 0 {
		t.Fatal("changed exact payload accepted")
	}
	// Signing with an expired policy must fail before touching a provider.
	var p evidence.Policy
	raw, _ = os.ReadFile(policy)
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	p.NotAfter = now.Add(-time.Minute).Unix()
	raw, _ = json.Marshal(p)
	if err := os.WriteFile(policy, raw, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	stderr.Reset()
	if code := run([]string{"evidence", "sign", "--policy", policy, "--payload", matrix}, nil, &out, &stderr); code == 0 || out.Len() != 0 {
		t.Fatal("expired policy signed")
	}
}
