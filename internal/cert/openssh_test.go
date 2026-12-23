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

// Exercise the actual OpenSSH option and validity syntax without a hardware CA.
func TestOpenSSHSignsExactlyReviewedScope(t *testing.T) {
	s, _ := sample(t)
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
	s.Principals = s.Principals[:1]
	if s.Verify(line) == nil {
		t.Fatal("accepted extra principal")
	}
}
