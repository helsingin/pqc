//go:build ignore

// Ephemeral browser fixture keys; requires Go 1.27. Never a production key store.
package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"os"
)

func main() {
	out := map[string][][]byte{}
	for _, name := range []string{"ca", "mirror", "leaf"} {
		p := mldsa.MLDSA44()
		if name == "leaf" {
			p = mldsa.MLDSA65()
		}
		k, e := mldsa.GenerateKey(p)
		if e != nil {
			panic(e)
		}
		priv, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			panic(e)
		}
		pub, e := x509.MarshalPKIXPublicKey(k.Public())
		if e != nil {
			panic(e)
		}
		out[name] = [][]byte{priv, pub}
	}
	if e := json.NewEncoder(os.Stdout).Encode(out); e != nil {
		panic(e)
	}
}
