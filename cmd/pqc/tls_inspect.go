package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"time"

	pqc "github.com/helsingin/pqc"
	"github.com/helsingin/pqc/migration"
)

func (a *app) runTLS(args []string) int {
	if len(args) == 0 {
		a.printTLSUsage()
		return 2
	}
	switch args[0] {
	case "inspect":
		return a.runTLSInspect(args[1:])
	case "readiness":
		return a.runTLSReadiness(args[1:])
	case "help", "-h", "--help":
		a.printTLSUsage()
		return 0
	default:
		return a.failUsage(fmt.Errorf("unknown tls command %q", args[0]), a.printTLSUsage)
	}
}

func (a *app) runTLSInspect(args []string) int {
	fs := a.flagSet("pqc tls inspect")
	cryptoPolicy := fs.String("crypto-policy", pqc.CryptoPolicyPQC, "versioned cryptographic assessment policy")
	helper := fs.String("openssl-helper", "", "use optional OpenSSL observer executable")
	helperHash := fs.String("openssl-sha256", "", "externally trusted helper SHA-256")
	var sigs stringList
	fs.Var(&sigs, "signature-algorithm", "offered OpenSSL handshake signature (repeatable)")
	jsonOut := fs.Bool("json", false, "write JSON report")
	serverName := fs.String("server-name", "", "override TLS server name")
	caFile := fs.String("ca", "", "CA PEM file for server verification")
	insecure := fs.Bool("insecure-skip-verify", false, "skip certificate verification")
	pqcPreferred := fs.Bool("pqc", true, "offer hybrids with P-384 fallback (false: Go defaults)")
	var groups stringList
	fs.Var(&groups, "group", "explicit key exchange group, e.g. MLKEM1024 or P-384 (repeatable; overrides default offers)")
	version := fs.String("tls-version", "", "probe exactly TLS 1.2 or 1.3 (values: 1.2, 1.3)")
	timeout := fs.Duration("timeout", 10*time.Second, "inspection timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		return a.failUsage(fmt.Errorf("tls inspect requires HOST:PORT"), a.printTLSUsage)
	}
	opts := pqc.TLSInspectOptions{
		CryptoPolicy:       *cryptoPolicy,
		ServerName:         *serverName,
		Timeout:            *timeout,
		InsecureSkipVerify: *insecure,
		PQC:                *pqcPreferred,
	}
	if err := configureInspectionProfile(fs, &opts, groups, *version); err != nil {
		return a.fail(err)
	}
	if *helper != "" {
		opts.OpenSSL = &pqc.OpenSSLInspectOptions{HelperPath: *helper, HelperSHA256: *helperHash, SignatureAlgorithms: sigs}
		if *caFile != "" {
			data, err := readBounded(*caFile, 1<<20)
			if err != nil {
				return a.fail(err)
			}
			if len(data) == 0 {
				return a.fail(fmt.Errorf("explicit CA file is empty"))
			}
			opts.OpenSSL.RootPEM = data
		}
	} else if *helperHash != "" || len(sigs) > 0 {
		return a.fail(fmt.Errorf("helper hash/signatures require --openssl-helper"))
	} else if *caFile != "" {
		pool, err := loadCertPool(*caFile)
		if err != nil {
			return a.fail(err)
		}
		opts.RootCAs = pool
	}
	report, err := pqc.InspectTLS(a.ctx, fs.Arg(0), opts)
	if err != nil {
		return a.fail(err)
	}
	if *jsonOut {
		return writeJSON(a.stdout, a.stderr, report)
	}
	printTLSReport(a, report)
	return 0
}

func (a *app) runTLSReadiness(args []string) int {
	fs := a.flagSet("pqc tls readiness")
	cryptoPolicy := fs.String("crypto-policy", pqc.CryptoPolicyPQC, "versioned cryptographic assessment policy")
	helper := fs.String("openssl-helper", "", "use optional OpenSSL observer executable")
	helperHash := fs.String("openssl-sha256", "", "externally trusted helper SHA-256")
	var sigs stringList
	fs.Var(&sigs, "signature-algorithm", "offered OpenSSL handshake signature (repeatable)")
	jsonOut := fs.Bool("json", false, "write JSON report")
	policyID := fs.String("policy", pqc.TLSReadinessPolicyPublicWeb2029, "readiness policy")
	serverName := fs.String("server-name", "", "override TLS server name")
	caFile := fs.String("ca", "", "CA PEM file for server verification")
	insecure := fs.Bool("insecure-skip-verify", false, "skip certificate verification")
	pqcPreferred := fs.Bool("pqc", true, "offer hybrids with P-384 fallback (false: Go defaults)")
	var groups stringList
	fs.Var(&groups, "group", "explicit key exchange group, e.g. MLKEM1024 or P-384 (repeatable; overrides default offers)")
	version := fs.String("tls-version", "", "probe exactly TLS 1.2 or 1.3 (values: 1.2, 1.3)")
	timeout := fs.Duration("timeout", 10*time.Second, "inspection timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		return a.failUsage(fmt.Errorf("tls readiness requires HOST:PORT"), a.printTLSUsage)
	}
	policy, err := pqc.ResolveTLSReadinessPolicy(*policyID)
	if err != nil {
		return a.fail(err)
	}
	opts := pqc.TLSInspectOptions{
		CryptoPolicy:       *cryptoPolicy,
		ServerName:         *serverName,
		Timeout:            *timeout,
		InsecureSkipVerify: *insecure,
		PQC:                *pqcPreferred,
	}
	if err := configureInspectionProfile(fs, &opts, groups, *version); err != nil {
		return a.fail(err)
	}
	if *helper != "" {
		opts.OpenSSL = &pqc.OpenSSLInspectOptions{HelperPath: *helper, HelperSHA256: *helperHash, SignatureAlgorithms: sigs}
		if *caFile != "" {
			data, err := readBounded(*caFile, 1<<20)
			if err != nil {
				return a.fail(err)
			}
			if len(data) == 0 {
				return a.fail(fmt.Errorf("explicit CA file is empty"))
			}
			opts.OpenSSL.RootPEM = data
		}
	} else if *helperHash != "" || len(sigs) > 0 {
		return a.fail(fmt.Errorf("helper hash/signatures require --openssl-helper"))
	} else if *caFile != "" {
		pool, err := loadCertPool(*caFile)
		if err != nil {
			return a.fail(err)
		}
		opts.RootCAs = pool
	}
	report, err := pqc.InspectTLS(a.ctx, fs.Arg(0), opts)
	if err != nil {
		return a.fail(err)
	}
	readiness := pqc.EvaluateTLSReadiness(report, policy, time.Now().UTC())
	report.Readiness = &readiness
	if *jsonOut {
		return writeJSON(a.stdout, a.stderr, report)
	}
	printTLSReadinessReport(a, report, readiness)
	return 0
}

// Explicit probe offers do not change managed client/daemon transport defaults.
func configureInspectionProfile(fs *flag.FlagSet, opts *pqc.TLSInspectOptions, groups []string, version string) error {
	if version != "" {
		switch version {
		case "1.2":
			opts.MinVersion, opts.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		case "1.3":
			opts.MinVersion, opts.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
		default:
			return fmt.Errorf("tls-version must be 1.2 or 1.3")
		}
	}
	if len(groups) == 0 {
		return nil
	}
	explicitPQC := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "pqc" {
			explicitPQC = true
		}
	})
	if explicitPQC && opts.PQC {
		return fmt.Errorf("choose --group or --pqc=true, not both")
	}
	opts.PQC = false
	seen := map[tls.CurveID]bool{}
	for _, name := range groups {
		group, err := migration.Group(name)
		if err != nil {
			return err
		}
		if seen[group] {
			return fmt.Errorf("duplicate probe group %q", name)
		}
		seen[group] = true
		// PQ key exchange mechanisms are defined only for TLS 1.3.
		if version == "1.2" && (group == tls.MLKEM1024 || group == tls.X25519MLKEM768 || group == tls.SecP256r1MLKEM768 || group == tls.SecP384r1MLKEM1024) {
			return fmt.Errorf("PQ key exchange group requires TLS 1.3")
		}
		opts.CurvePreferences = append(opts.CurvePreferences, group)
	}
	return nil
}

func printTLSReport(a *app, report pqc.TLSReport) {
	if report.Authentication != nil {
		fmt.Fprintf(a.stdout, "handshake_signature: %s\ncertificate_path_authentication: %s\nauthentication: %s\n", report.HandshakeSignature, report.Authentication.CertificatePath, report.Authentication.Status)
	}
	printCryptoAssessment(a, report.CryptoAssessment)
	printBrowserAssessment(a, report.BrowserAssessment)
	_, _ = fmt.Fprintf(a.stdout, "target: %s\n", report.Target)
	_, _ = fmt.Fprintf(a.stdout, "tls: %s\n", report.TLSVersion)
	_, _ = fmt.Fprintf(a.stdout, "cipher_suite: %s\n", report.CipherSuite)
	_, _ = fmt.Fprintf(a.stdout, "key_exchange: %s\n", report.KeyExchange)
	_, _ = fmt.Fprintf(a.stdout, "hybrid_pqc_key_exchange: %t\n", report.HybridPQCKeyExchange)
	_, _ = fmt.Fprintf(a.stdout, "verified: %t\n", report.Verified)
	if report.VerificationMode != "" {
		_, _ = fmt.Fprintf(a.stdout, "verification_mode: %s\n", report.VerificationMode)
	}
	_, _ = fmt.Fprintf(a.stdout, "certificate_chain_bytes: %d\n", report.CertificateChainBytes)
	if report.Leaf != nil {
		_, _ = fmt.Fprintf(a.stdout, "leaf_subject: %s\n", report.Leaf.Subject)
		_, _ = fmt.Fprintf(a.stdout, "leaf_signature_algorithm: %s\n", report.Leaf.SignatureAlgorithm)
		_, _ = fmt.Fprintf(a.stdout, "leaf_public_key_algorithm: %s\n", report.Leaf.PublicKeyAlgorithm)
		_, _ = fmt.Fprintf(a.stdout, "leaf_not_after: %s\n", report.Leaf.NotAfter.Format(time.RFC3339))
	}
	if report.VerificationError != "" {
		_, _ = fmt.Fprintf(a.stdout, "verification_error: %s\n", report.VerificationError)
	}
	for _, warning := range report.Warnings {
		_, _ = fmt.Fprintf(a.stdout, "warning: %s\n", warning)
	}
}

func printTLSReadinessReport(a *app, report pqc.TLSReport, readiness pqc.TLSReadiness) {
	if report.Authentication != nil {
		fmt.Fprintf(a.stdout, "handshake_signature: %s\ncertificate_path_authentication: %s\nauthentication: %s\n", report.HandshakeSignature, report.Authentication.CertificatePath, report.Authentication.Status)
	}
	printCryptoAssessment(a, report.CryptoAssessment)
	printBrowserAssessment(a, report.BrowserAssessment)
	_, _ = fmt.Fprintf(a.stdout, "target: %s\n", report.Target)
	_, _ = fmt.Fprintf(a.stdout, "policy: %s\n", readiness.Policy.ID)
	_, _ = fmt.Fprintf(a.stdout, "ready_for_47_day_certs: %t\n", readiness.ReadyFor47DayCerts)
	_, _ = fmt.Fprintf(a.stdout, "certificate_validity_days: %d\n", readiness.CertificateValidityDays)
	_, _ = fmt.Fprintf(a.stdout, "days_until_expiry: %d\n", readiness.DaysUntilExpiry)
	_, _ = fmt.Fprintf(a.stdout, "renewal_window_risk: %s\n", readiness.RenewalWindowRisk)
	_, _ = fmt.Fprintf(a.stdout, "recommended_renewal_cadence_days: %d\n", readiness.RecommendedRenewalCadenceDays)
	_, _ = fmt.Fprintf(a.stdout, "recommended_renewal_lead_time_days: %d\n", readiness.RecommendedRenewalLeadTimeDays)
	_, _ = fmt.Fprintf(a.stdout, "san_count: %d\n", readiness.SANCount)
	_, _ = fmt.Fprintf(a.stdout, "san_dcv_reuse_risk: %s\n", readiness.SANDCVReuseRisk)
	_, _ = fmt.Fprintf(a.stdout, "certificate_chain_bytes: %d\n", readiness.ChainSizeBytes)
	_, _ = fmt.Fprintf(a.stdout, "certificate_count: %d\n", readiness.CertificateCount)
	_, _ = fmt.Fprintf(a.stdout, "leaf_signature_algorithm: %s\n", readiness.LeafSignatureAlgorithm)
	_, _ = fmt.Fprintf(a.stdout, "leaf_public_key_algorithm: %s\n", readiness.LeafPublicKeyAlgorithm)
	_, _ = fmt.Fprintf(a.stdout, "hybrid_pqc_key_exchange: %t\n", readiness.HybridPQCKeyExchange)
	_, _ = fmt.Fprintf(a.stdout, "verified: %t\n", readiness.Verified)
	if report.VerificationMode != "" {
		_, _ = fmt.Fprintf(a.stdout, "verification_mode: %s\n", report.VerificationMode)
	}
	for _, finding := range readiness.Findings {
		_, _ = fmt.Fprintf(a.stdout, "%s: %s: %s\n", finding.Severity, finding.Subject, finding.Message)
	}
}

func (a *app) printTLSUsage() {
	_, _ = fmt.Fprint(a.stderr, `Usage:
  pqc tls inspect [--json] [--crypto-policy POLICY] [--server-name NAME] HOST:PORT
  pqc tls readiness [--json] [--policy public-web-2029] [--crypto-policy POLICY] [--server-name NAME] HOST:PORT

Probe selection (both commands): --group NAME [--group NAME ...] --tls-version 1.2|1.3
Groups: X25519, P-256, P-384, P-521, X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024.
Explicit groups replace default offers; PQ groups require TLS 1.3.
Omitting these flags retains existing inspection defaults.

Optional observer: --openssl-helper FILE --openssl-sha256 TRUSTED_SHA256
  [--signature-algorithm mldsa65 ...] [--ca exclusive-roots.pem]
The helper requires OpenSSL 3.5+; its digest does not pin dynamic libraries.

Cryptographic policies: pqc-v1 (default), cnsa2-2026-v1, cnsa1-transition-2026-v1.
Assessment does not enforce a transport policy or certify CNSA compliance.
`)
}

func printCryptoAssessment(a *app, assessment *pqc.CryptoAssessment) {
	if assessment == nil {
		return
	}
	fmt.Fprintf(a.stdout, "crypto_policy: %s\ncrypto_status: %s\n", assessment.Policy.ID, assessment.Status)
	for _, f := range assessment.Findings {
		fmt.Fprintf(a.stdout, "%s: %s: %s (%s)\n", f.Status, f.Subject, f.Reason, f.Observed)
	}
}

func printBrowserAssessment(a *app, assessment *pqc.TLSBrowserAssessment) {
	if assessment == nil {
		return
	}
	fmt.Fprintf(a.stdout, "browser_policy: %s\nbrowser_rule_status: %s\nbrowser_deadline: %s\nbrowser_deadline_reached: %t\n", assessment.Policy.ID, assessment.Status, assessment.Policy.EffectiveDate.Format("2006-01-02"), assessment.DeadlineReached)
	fmt.Fprintf(a.stdout, "browser_scope: %s\n", assessment.Policy.Scope)
	for _, path := range assessment.Paths {
		fmt.Fprintf(a.stdout, "browser_path[%d]: %s\n", path.PathIndex, path.Status)
	}
	for _, finding := range assessment.Findings {
		fmt.Fprintf(a.stdout, "%s: %s: %s\n", finding.Severity, finding.Subject, finding.Message)
	}
}
