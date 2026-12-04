package main

import (
	"fmt"
	"time"

	"github.com/helsingin/pqc"
	"github.com/helsingin/pqc/evidence"
	"github.com/helsingin/pqc/internal/strictjson"
	"github.com/helsingin/pqc/migration"
)

func readStrictFile(path string, value any, limit int64) error {
	data, err := readBounded(path, limit)
	if err != nil {
		return err
	}
	return strictjson.Decode(data, value, true)
}
func trustedPublicFiles(files []string) ([]pqc.PublicKey, error) {
	if len(files) == 0 || len(files) > 8 {
		return nil, fmt.Errorf("supply 1..8 explicitly trusted public-key files in policy order")
	}
	keys := make([]pqc.PublicKey, 0, len(files))
	for _, file := range files {
		var key pqc.PublicKey
		if err := readStrictFile(file, &key, 1<<20); err != nil {
			return nil, err
		}
		if _, err := evidence.KeyReference(key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}
func (a *app) runEvidence(args []string) int {
	if len(args) == 0 || args[0] == "help" {
		fmt.Fprintln(a.stderr, `Usage:
  pqc evidence policy --id ID --version N --purpose PURPOSE --context CONTEXT --not-before RFC3339 --not-after RFC3339 --public-key FILE [--public-key FILE ...]
  pqc evidence sign --policy trusted-policy.json --payload observations.json [manager access flags]
  pqc evidence verify --policy trusted-policy.json --payload observations.json --public-key FILE [--public-key FILE ...] evidence.json
  pqc evidence inspect evidence.json

All policy signers are required. Provision trusted policy and public keys separately;
never obtain verification trust from the evidence being verified. Sign outputs detached
evidence v2; retain the exact payload bytes. Inspect does not authenticate evidence.`)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	fs := a.flagSet("pqc evidence " + args[0])
	switch args[0] {
	case "policy":
		id := fs.String("id", "", "policy identity")
		version := fs.Int("version", 1, "policy version")
		purpose := fs.String("purpose", "", "evidence purpose")
		context := fs.String("context", "", "application context")
		start := fs.String("not-before", "", "UTC policy interval start")
		end := fs.String("not-after", "", "UTC policy interval end (exclusive)")
		var files stringList
		fs.Var(&files, "public-key", "trusted public key in required order")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			return a.fail(fmt.Errorf("policy takes flags only"))
		}
		keys, err := trustedPublicFiles(files)
		if err != nil {
			return a.fail(err)
		}
		from, err := time.Parse(time.RFC3339, *start)
		if err != nil {
			return a.fail(err)
		}
		to, err := time.Parse(time.RFC3339, *end)
		if err != nil {
			return a.fail(err)
		}
		p := evidence.Policy{Schema: evidence.PolicySchema, ID: *id, Version: *version, Purpose: *purpose, Context: *context, NotBefore: from.Unix(), NotAfter: to.Unix()}
		for _, key := range keys {
			ref, _ := evidence.KeyReference(key)
			p.Signers = append(p.Signers, ref)
		}
		if _, err := evidence.NewStatement(p, nil, "application/octet-stream", from, nil); err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, p)
	case "sign":
		policy := fs.String("policy", "", "externally provisioned signer policy")
		payload := fs.String("payload", "", "exact payload file")
		media := fs.String("media-type", "application/json", "payload media type")
		random := fs.Bool("randomized", false, "randomized signing")
		var opts clientOptions
		registerClientFlags(fs, &opts)
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			return a.fail(fmt.Errorf("sign takes flags only"))
		}
		var p evidence.Policy
		if err := readStrictFile(*policy, &p, evidence.MaxDocumentBytes); err != nil {
			return a.fail(err)
		}
		data, err := readBounded(*payload, migration.MaxDocumentBytes)
		if err != nil {
			return a.fail(err)
		}
		statement, err := evidence.NewStatement(p, data, *media, time.Now().UTC(), nil)
		if err != nil {
			return a.fail(err)
		}
		client, err := openCommandClient(fs, opts)
		if err != nil {
			return a.fail(err)
		}
		providers := make([]pqc.SigningProvider, len(p.Signers))
		for i := range providers {
			providers[i] = client
		}
		document, err := evidence.Sign(a.ctx, statement, providers, *random)
		if err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, document)
	case "verify":
		policy := fs.String("policy", "", "externally trusted signer policy")
		payload := fs.String("payload", "", "exact payload file")
		var files stringList
		fs.Var(&files, "public-key", "externally trusted public key in policy order")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			return a.fail(fmt.Errorf("verify requires evidence.json"))
		}
		var p evidence.Policy
		if err := readStrictFile(*policy, &p, evidence.MaxDocumentBytes); err != nil {
			return a.fail(err)
		}
		keys, err := trustedPublicFiles(files)
		if err != nil {
			return a.fail(err)
		}
		data, err := readBounded(*payload, migration.MaxDocumentBytes)
		if err != nil {
			return a.fail(err)
		}
		encoded, err := readBounded(fs.Arg(0), evidence.MaxDocumentBytes)
		if err != nil {
			return a.fail(err)
		}
		document, err := evidence.Decode(encoded)
		if err != nil {
			return a.fail(err)
		}
		if err := evidence.Verify(document, data, p, keys, time.Now().UTC()); err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, map[string]any{"verified": true, "policy_id": p.ID, "policy_version": p.Version, "scope": "Payload integrity and required signer policy; observation completeness, correctness and historical time are not established"})
	case "inspect":
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			return a.fail(fmt.Errorf("inspect requires evidence.json"))
		}
		data, err := readBounded(fs.Arg(0), evidence.MaxDocumentBytes)
		if err != nil {
			return a.fail(err)
		}
		statement, err := evidence.Inspect(data)
		if err != nil {
			return a.fail(err)
		}
		return writeJSON(a.stdout, a.stderr, map[string]any{"authenticated": false, "statement": statement})
	default:
		return a.fail(fmt.Errorf("unknown evidence command %q", args[0]))
	}
}
