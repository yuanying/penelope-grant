package cert_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/yuanying/penelope-grant/internal/cert"
	"golang.org/x/crypto/ssh"
)

func sample(t *testing.T) (cert.Spec, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	return cert.Spec{ID: "iris/req-7", Principals: []string{"iris:alpha", "iris:beta"}, Source: "192.0.2.1/32", PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPcWYrAjcc6YHDDDWz1OuF/ItuZaTcvrmNauHdWh76H7", CA: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey()))), From: now.Add(-5 * time.Minute), Before: now.Add(time.Hour)}, ca
}

func TestRejectEvenSignedExtraPermissions(t *testing.T) {
	s, ca := sample(t)
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	c := ssh.Certificate{CertType: ssh.UserCert, Key: key, KeyId: s.ID, ValidPrincipals: s.Principals, ValidAfter: uint64(s.From.Unix()), ValidBefore: uint64(s.Before.Unix()), Permissions: ssh.Permissions{
		CriticalOptions: map[string]string{"source-address": s.Source},
		Extensions:      map[string]string{"permit-pty": "", "permit-agent-forwarding": ""},
	}}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if s.Verify(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(&c)))) == nil {
		t.Fatal("accepted forwarding")
	}
}

func TestWarnOnShortRemainingCALifetime(t *testing.T) {
	now := time.Date(2027, 12, 14, 21, 14, 0, 0, time.Local)
	// Japanese sc_auth output includes a comma between the date and time.
	rows := `Key Type Public Key Hash                                    Prot Label        Common Name  Email Address Valid To          Valid
p-256-ne SHA256:other bio  demo-label demo-label               2028/12/23, 21:14 YES
p-256-ne SHA256:here bio  demo-label demo-label               2027/12/23, 21:14 YES`
	if got := cert.Expiry(rows, "SHA256:here", now); !strings.Contains(got, "警告") || !strings.Contains(got, "9 日") {
		t.Fatal(got)
	}
	if got := cert.Expiry(rows, "SHA256:absent", now); !strings.Contains(got, "不明") {
		t.Fatal(got)
	}
}
