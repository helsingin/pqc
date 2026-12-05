package migration

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/helsingin/pqc"
)

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Component struct {
	Type       string         `json:"type"`
	Ref        string         `json:"bom-ref"`
	Name       string         `json:"name"`
	Crypto     map[string]any `json:"cryptoProperties"`
	Properties []Property     `json:"properties,omitempty"`
}
type Service struct {
	Ref        string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Endpoints  []string   `json:"endpoints"`
	Properties []Property `json:"properties"`
}
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}
type CBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	Version      int            `json:"version"`
	Metadata     map[string]any `json:"metadata"`
	Components   []Component    `json:"components"`
	Services     []Service      `json:"services"`
	Dependencies []Dependency   `json:"dependencies"`
}

func ref(kind, value string) string { return "pqc:" + kind + ":" + Digest([]byte(value)) }

// ExportCBOM exports observed public cryptographic assets using CycloneDX 1.6.
// A failed probe contributes no inferred algorithm support. No secret material,
// guessed security levels or compliance declarations are exported.
func ExportCBOM(m Matrix) (CBOM, error) {
	b := CBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Metadata: map[string]any{"timestamp": m.FinishedAt.UTC().Format(time.RFC3339Nano), "properties": []Property{{"pqc:observation-sha256", matrixDigest(m)}, {"pqc:scope", "Observed TLS assets only; unverified certificates are observations, not trusted identities"}, {"pqc:observer", m.Tool.Name + " " + m.Tool.Version}, {"pqc:revision", m.Tool.Revision}}}, Components: []Component{}, Services: []Service{}, Dependencies: []Dependency{}}
	if err := m.Validate(); err != nil {
		return b, err
	}
	components := map[string]Component{}
	deps := map[string]map[string]bool{}
	link := func(from, to string) {
		if deps[from] == nil {
			deps[from] = map[string]bool{}
		}
		deps[from][to] = true
	}
	algorithm := func(name, primitive string) string {
		if name == "" {
			name = "unknown"
		}
		id := ref("algorithm", primitive+":"+name)
		components[id] = Component{Type: "cryptographic-asset", Ref: id, Name: name, Crypto: map[string]any{"assetType": "algorithm", "algorithmProperties": map[string]any{"primitive": primitive}}}
		return id
	}
	addCert := func(cert pqc.TLSCertificate) string {
		identity := cert.FingerprintSHA256
		if identity == "" {
			raw, _ := json.Marshal(cert)
			identity = Digest(raw)
		}
		id := ref("certificate", identity)
		name := cert.Subject
		if name == "" {
			name = "Observed certificate"
		}
		signature := algorithm(cert.SignatureAlgorithm, "signature")
		publicName := cert.PublicKeyAlgorithm
		if curve := cert.PublicKeyParameters["curve"]; curve != "" {
			publicName += "/" + curve
		}
		if bits := cert.PublicKeyParameters["bits"]; bits != "" {
			publicName += "/" + bits
		}
		keyAlg := algorithm(publicName, "unknown")
		keyID := cert.PublicKeySHA256
		if keyID == "" {
			keyID = "certificate:" + identity
		}
		keyRef := ref("public-key", keyID)
		components[keyRef] = Component{Type: "cryptographic-asset", Ref: keyRef, Name: publicName + " public key", Crypto: map[string]any{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": map[string]any{"type": "public-key", "id": keyID, "algorithmRef": keyAlg}}}
		props := map[string]any{"subjectName": cert.Subject, "issuerName": cert.Issuer, "certificateFormat": "X.509", "signatureAlgorithmRef": signature, "subjectPublicKeyRef": keyRef}
		if !cert.NotBefore.IsZero() {
			props["notValidBefore"] = cert.NotBefore.UTC().Format(time.RFC3339Nano)
		}
		if !cert.NotAfter.IsZero() {
			props["notValidAfter"] = cert.NotAfter.UTC().Format(time.RFC3339Nano)
		}
		components[id] = Component{Type: "cryptographic-asset", Ref: id, Name: name, Crypto: map[string]any{"assetType": "certificate", "certificateProperties": props}, Properties: []Property{{"pqc:sha256", identity}, {"pqc:is-ca", strconv.FormatBool(cert.IsCA)}}}
		link(id, signature)
		link(id, keyRef)
		link(keyRef, keyAlg)
		return id
	}
	targets := map[string]Target{}
	for _, t := range m.Plan.Targets {
		targets[t.ID] = t
	}
	for _, p := range m.Probes {
		id := ref("probe", probeKey(p))
		t := targets[p.TargetID]
		endpoint := t.Address
		if !strings.Contains(endpoint, "://") {
			endpoint = "https://" + endpoint
		}
		service := Service{Ref: id, Name: t.ID + " / " + p.ProfileID + " / " + p.TrustID, Endpoints: []string{endpoint}, Properties: []Property{{"pqc:outcome", p.Outcome}, {"pqc:observed-at", p.StartedAt.UTC().Format(time.RFC3339Nano)}, {"pqc:trust-input", p.TrustID}, {"pqc:profile", p.ProfileID}}}
		if p.Report != nil {
			r := p.Report
			service.Properties = append(service.Properties, Property{"pqc:verified", strconv.FormatBool(r.Verified)}, Property{"pqc:remote-address", r.RemoteAddress})
			primitive := "key-agree"
			if r.HybridPQCKeyExchange {
				primitive = "combiner"
			} else if r.KeyExchange == "MLKEM1024" {
				primitive = "kem"
			}
			if r.Observer != nil {
				service.Properties = append(service.Properties, Property{"pqc:observer", r.Observer.Backend + " " + r.Observer.Version}, Property{"pqc:observer-sha256", r.Observer.HelperSHA256}, Property{"pqc:authentication", pqc.EvaluateTLSAuthentication(*r).Status})
				if r.HandshakeSignature != "" {
					link(id, algorithm(r.HandshakeSignature, "signature"))
				}
			}
			kex := algorithm(r.KeyExchange, primitive)
			cipher := algorithm(r.CipherSuite, "unknown")
			protocolID := ref("protocol", r.TLSVersion+":"+r.KeyExchange+":"+r.CipherSuite)
			components[protocolID] = Component{Type: "cryptographic-asset", Ref: protocolID, Name: r.TLSVersion, Crypto: map[string]any{"assetType": "protocol", "protocolProperties": map[string]any{"type": "tls", "version": strings.TrimPrefix(r.TLSVersion, "TLS "), "cryptoRefArray": []string{kex, cipher}}}}
			link(protocolID, kex)
			link(protocolID, cipher)
			link(id, protocolID)
			for _, c := range r.Certificates {
				link(id, addCert(c))
			}
			if r.Verified {
				for _, path := range r.VerifiedChains {
					for _, c := range path {
						link(id, addCert(c))
					}
				}
			}
		} else {
			service.Properties = append(service.Properties, Property{"pqc:limitation", "Inconclusive probe; no cryptographic support inferred"})
		}
		b.Services = append(b.Services, service)
	}
	for _, c := range components {
		b.Components = append(b.Components, c)
	}
	sort.Slice(b.Components, func(i, j int) bool { return b.Components[i].Ref < b.Components[j].Ref })
	for from, targets := range deps {
		d := Dependency{Ref: from, DependsOn: []string{}}
		for to := range targets {
			d.DependsOn = append(d.DependsOn, to)
		}
		sort.Strings(d.DependsOn)
		b.Dependencies = append(b.Dependencies, d)
	}
	sort.Slice(b.Dependencies, func(i, j int) bool { return b.Dependencies[i].Ref < b.Dependencies[j].Ref })
	if len(b.Services) != len(m.Probes) {
		return b, fmt.Errorf("migration: incomplete CBOM export")
	}
	return b, nil
}
