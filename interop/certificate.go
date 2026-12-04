// Package interop provides narrowly scoped checks against external wire formats.
// A primitive or proof check is not a browser trust or complete PKIX verdict.
package interop

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const MaxCertificateBytes = 1 << 20

type CertificateSignatureResult struct {
	Schema            string `json:"schema"`
	Algorithm         string `json:"algorithm"`
	CertificateSHA256 string `json:"certificate_sha256"`
	IssuerSHA256      string `json:"issuer_sha256"`
	SignatureVerified bool   `json:"signature_verified"`
	Scope             string `json:"scope"`
}

func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func CertificateDER(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > MaxCertificateBytes {
		return nil, fmt.Errorf("interop: invalid certificate size")
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		block, rest := pem.Decode(trimmed)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || len(bytes.TrimSpace(rest)) > 0 {
			return nil, fmt.Errorf("interop: expected exactly one public certificate PEM block")
		}
		data = block.Bytes
	}
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(data, &raw)
	if err != nil || len(rest) > 0 || raw.Tag != asn1.TagSequence || raw.Class != 0 {
		return nil, fmt.Errorf("interop: malformed certificate DER")
	}
	return data, nil
}

// VerifyMLDSACertificateSignature checks RFC 9881 pure ML-DSA certificate
// signatures with CIRCL, independently of the generator. It does not validate
// issuer trust, certificate validity, name constraints, revocation or a TLS peer.
func VerifyMLDSACertificateSignature(certificate, issuer []byte) (CertificateSignatureResult, error) {
	result := CertificateSignatureResult{Schema: "pqc.mldsa-certificate-signature.v1", Scope: "Certificate signature only; caller establishes issuer trust and performs full PKIX and hostname validation separately"}
	der, err := CertificateDER(certificate)
	if err != nil {
		return result, err
	}
	issuerDER, err := CertificateDER(issuer)
	if err != nil {
		return result, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return result, err
	}
	ca, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return result, err
	}
	var wire struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &wire)
	if err != nil || len(rest) > 0 || wire.Signature.BitLength != len(wire.Signature.Bytes)*8 || len(wire.Algorithm.Parameters.FullBytes) > 0 {
		return result, fmt.Errorf("interop: invalid ML-DSA signature encoding/parameters")
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err = asn1.Unmarshal(ca.RawSubjectPublicKeyInfo, &spki)
	if err != nil || len(rest) > 0 || spki.PublicKey.BitLength != len(spki.PublicKey.Bytes)*8 || len(spki.Algorithm.Parameters.FullBytes) > 0 || !wire.Algorithm.Algorithm.Equal(spki.Algorithm.Algorithm) {
		return result, fmt.Errorf("interop: issuer key does not match exact ML-DSA signature parameter set")
	}
	signature, key, message := wire.Signature.Bytes, spki.PublicKey.Bytes, cert.RawTBSCertificate
	valid := false
	switch wire.Algorithm.Algorithm.String() {
	case "2.16.840.1.101.3.4.3.17":
		result.Algorithm = "ML-DSA-44"
		var pub mldsa44.PublicKey
		if err := pub.UnmarshalBinary(key); err != nil {
			return result, err
		}
		valid = mldsa44.Verify(&pub, message, nil, signature)
	case "2.16.840.1.101.3.4.3.18":
		result.Algorithm = "ML-DSA-65"
		var pub mldsa65.PublicKey
		if err := pub.UnmarshalBinary(key); err != nil {
			return result, err
		}
		valid = mldsa65.Verify(&pub, message, nil, signature)
	case "2.16.840.1.101.3.4.3.19":
		result.Algorithm = "ML-DSA-87"
		var pub mldsa87.PublicKey
		if err := pub.UnmarshalBinary(key); err != nil {
			return result, err
		}
		valid = mldsa87.Verify(&pub, message, nil, signature)
	default:
		return result, fmt.Errorf("interop: unsupported certificate signature algorithm")
	}
	if !valid {
		return result, fmt.Errorf("interop: ML-DSA certificate signature is invalid")
	}
	result.SignatureVerified = true
	result.CertificateSHA256 = digest(der)
	result.IssuerSHA256 = digest(issuerDER)
	return result, nil
}
