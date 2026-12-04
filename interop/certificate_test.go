package interop

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenSSLMLDSACertificateSignatures(t *testing.T) {
	for _, algorithm := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(algorithm, func(t *testing.T) {
			ca, err := os.ReadFile(filepath.Join("testdata", "mldsa", algorithm+".ca.pem"))
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := os.ReadFile(filepath.Join("testdata", "mldsa", algorithm+".leaf.pem"))
			if err != nil {
				t.Fatal(err)
			}
			result, err := VerifyMLDSACertificateSignature(leaf, ca)
			if err != nil || !result.SignatureVerified || result.Algorithm != algorithm {
				t.Fatalf("OpenSSL/CIRCL interoperability: %+v %v", result, err)
			}
			block, _ := pem.Decode(leaf)
			block.Bytes[len(block.Bytes)-1] ^= 1
			if _, err := VerifyMLDSACertificateSignature(block.Bytes, ca); err == nil {
				t.Fatal("corrupt signature accepted")
			}
			if _, err := VerifyMLDSACertificateSignature(append(leaf, ca...), ca); err == nil {
				t.Fatal("extra certificate accepted")
			}
		})
	}
}
func FuzzCertificateDER(f *testing.F) {
	f.Add([]byte("malformed"))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = CertificateDER(data) })
}
func FuzzMLDSACertificateSignature(f *testing.F) {
	leaf, err := os.ReadFile("testdata/mldsa/ML-DSA-65.leaf.pem")
	if err != nil {
		f.Fatal(err)
	}
	ca, err := os.ReadFile("testdata/mldsa/ML-DSA-65.ca.pem")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(leaf, ca)
	f.Add([]byte("bad"), []byte("bad"))
	f.Fuzz(func(t *testing.T, leaf, ca []byte) { _, _ = VerifyMLDSACertificateSignature(leaf, ca) })
}
