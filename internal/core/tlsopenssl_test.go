package core

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestObserverHelperTrustAndBounds(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX optional helper")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "helper")
	body := []byte("#!/bin/sh\nprintf '%s' '{\"schema\":\"unknown\"}'\n")
	if err := os.WriteFile(source, body, 0700); err != nil {
		t.Fatal(err)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(body))
	if _, err := trustedHelper(source, strings.Repeat("0", 64), t.TempDir()); err == nil {
		t.Fatal("wrong digest accepted")
	}
	copied, err := trustedHelper(source, hash, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("changed"), 0700); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(copied)
	if err != nil || string(got) != string(body) {
		t.Fatal("helper not isolated from replacement")
	}
	for _, tc := range []struct {
		name, body string
		timeout    time.Duration
	}{
		{"unknown schema", string(body), time.Second},
		{"duplicate field", "#!/bin/sh\nprintf '%s' '{\"schema\":\"x\",\"schema\":\"y\"}'\n", time.Second},
		{"deadline", "#!/bin/sh\nexec sleep 10\n", 20 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := []byte(tc.body)
			os.WriteFile(source, b, 0700)
			start := time.Now()
			_, err := InspectTLS(context.Background(), "127.0.0.1:443", TLSInspectOptions{Timeout: tc.timeout, OpenSSL: &OpenSSLInspectOptions{HelperPath: source, HelperSHA256: fmt.Sprintf("%x", sha256.Sum256(b))}})
			if err == nil {
				t.Fatal("invalid helper accepted")
			}
			if time.Since(start) > 3*time.Second {
				t.Fatal("deadline not bounded")
			}
		})
	}
	if validatePublicRoots([]byte{}) == nil {
		t.Fatal("explicit empty trust silently became system trust")
	}
	var output cappedOutput
	output.Write(make([]byte, 16<<20))
	output.Write([]byte("overflow"))
	if !output.exceeded || output.Len() != 16<<20 {
		t.Fatal("output cap failed")
	}
	if validatePublicRoots([]byte("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----")) == nil {
		t.Fatal("private key accepted as trust")
	}
}
