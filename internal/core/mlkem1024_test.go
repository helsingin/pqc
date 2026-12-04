package core_test

import (
	"encoding/json"
	"testing"

	"github.com/helsingin/pqc"
	filestore "github.com/helsingin/pqc/store/file"
)

func TestMLKEMEnvelopeAlgorithmsRotationAndTampering(t *testing.T) {
	for _, algorithm := range []pqc.Algorithm{pqc.AlgorithmMLKEM768, pqc.AlgorithmMLKEM1024} {
		t.Run(string(algorithm), func(t *testing.T) {
			dir := t.TempDir()
			store, err := filestore.New(dir)
			if err != nil {
				t.Fatal(err)
			}
			manager := pqc.NewManager(store)
			if _, err = manager.Generate(t.Context(), pqc.GenerateRequest{ID: "key", Algorithm: algorithm}); err != nil {
				t.Fatal(err)
			}
			envelope, err := manager.Encrypt(t.Context(), "key", []byte("payload"), pqc.EncryptOptions{AAD: []byte("context")})
			if err != nil {
				t.Fatal(err)
			}
			wantKDF := pqc.KDFHKDFSHA256
			if algorithm == pqc.AlgorithmMLKEM1024 {
				wantKDF = pqc.KDFHKDFSHA384
			}
			if envelope.KDF != wantKDF || envelope.KEM != algorithm {
				t.Fatalf("wrong suite: %+v", envelope)
			}
			public, err := manager.ExportPublic(t.Context(), "key")
			if err != nil || public.Algorithm != algorithm {
				t.Fatalf("public: %+v %v", public, err)
			}
			if _, err = manager.Rotate(t.Context(), "key"); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			var restored pqc.Envelope
			if err = json.Unmarshal(encoded, &restored); err != nil {
				t.Fatal(err)
			}
			// Reopen the store and decrypt the historical version.
			reopened, err := filestore.New(dir)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := pqc.NewManager(reopened).Decrypt(t.Context(), &restored, pqc.EncryptOptions{AAD: []byte("context")})
			if err != nil || string(plain) != "payload" {
				t.Fatalf("historical decrypt: %s %v", plain, err)
			}
			for name, change := range map[string]func(*pqc.Envelope){
				"kdf": func(e *pqc.Envelope) {
					if e.KDF == pqc.KDFHKDFSHA256 {
						e.KDF = pqc.KDFHKDFSHA384
					} else {
						e.KDF = pqc.KDFHKDFSHA256
					}
				},
				"algorithm": func(e *pqc.Envelope) {
					if e.KEM == pqc.AlgorithmMLKEM768 {
						e.KEM = pqc.AlgorithmMLKEM1024
					} else {
						e.KEM = pqc.AlgorithmMLKEM768
					}
				},
				"short capsule": func(e *pqc.Envelope) { e.EncapsulatedKey = e.EncapsulatedKey[:1] },
				"capsule":       func(e *pqc.Envelope) { e.EncapsulatedKey[0] ^= 1 },
				"ciphertext":    func(e *pqc.Envelope) { e.Ciphertext[0] ^= 1 },
				"nonce":         func(e *pqc.Envelope) { e.Nonce = nil },
				"version":       func(e *pqc.Envelope) { e.KeyVersion = 2 },
			} {
				t.Run(name, func(t *testing.T) {
					var changed pqc.Envelope
					if err := json.Unmarshal(encoded, &changed); err != nil {
						t.Fatal(err)
					}
					change(&changed)
					if _, err := manager.Decrypt(t.Context(), &changed, pqc.EncryptOptions{AAD: []byte("context")}); err == nil {
						t.Fatal("tampering accepted")
					}
				})
			}
			if _, err := manager.Decrypt(t.Context(), envelope, pqc.EncryptOptions{AAD: []byte("wrong")}); err == nil {
				t.Fatal("wrong AAD accepted")
			}
		})
	}
	for _, name := range []string{"ML-KEM-1024", "mlkem1024", "ml_kem_1024"} {
		a, err := pqc.ParseAlgorithm(name)
		if err != nil || a != pqc.AlgorithmMLKEM1024 {
			t.Fatalf("parse %s: %s %v", name, a, err)
		}
	}
}
