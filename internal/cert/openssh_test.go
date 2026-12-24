//go:build openssh

package cert_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"github.com/yuanying/penelope-grant/internal/cert"
	"golang.org/x/crypto/ssh"
)

func TestSigningFailureReportsBoundedTerminalSafeDiagnostic(t *testing.T) {
	s, _ := sample(t)
	// The missing key path is echoed in the real ssh-keygen diagnostic.
	path := t.TempDir() + "/missing-ca\x1b[2J\n\u202e" + strings.Repeat("/subdir", 100) + "/end-marker"
	_, err := (cert.Keygen{Key: path}).Sign(s)
	if err == nil || !strings.Contains(err.Error(), "missing-ca") {
		t.Fatalf("missing ssh-keygen diagnostic: %v", err)
	}
	if strings.ContainsAny(err.Error(), "\x1b\r\n\u202e") || strings.Contains(err.Error(), "end-marker") {
		t.Fatalf("unsafe or unbounded diagnostic: %q", err)
	}
}

// Exercise the actual OpenSSH option and validity syntax without a hardware CA.
func TestOpenSSHSignsExactlyReviewedScope(t *testing.T) {
	s, _ := sample(t)
	s.Source = "192.0.2.9/32,192.0.2.3/32"
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s.CA = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey())))
	path := t.TempDir() + "/test-ca"
	if err := os.WriteFile(path, pem.EncodeToMemory(key), 0600); err != nil {
		t.Fatal(err)
	}
	line, err := (cert.Keygen{Key: path}).Sign(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(line); err != nil {
		t.Fatal(err)
	}
	narrow := s
	narrow.Source = "192.0.2.9/32"
	if narrow.Verify(line) == nil {
		t.Fatal("accepted extra source")
	}
	s.Principals = s.Principals[:1]
	if s.Verify(line) == nil {
		t.Fatal("accepted extra principal")
	}
	s.Source, s.Command = "", "issue iris repair 3600 mac-20260101-abcd"
	s.Principals = []string{"kube-issuer:demo"}
	line, err = (cert.Keygen{Key: path}).Sign(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(line); err != nil {
		t.Fatal(err)
	}
	s.Command += "0"
	if s.Verify(line) == nil {
		t.Fatal("accepted a different forced command")
	}
}
