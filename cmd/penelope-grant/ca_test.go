package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yuanying/penelope-grant/internal/config"
	"golang.org/x/crypto/ssh"
)

func TestEmptyExplicitCAIsNotAutomatic(t *testing.T) {
	if err := run([]string{"--ca=", "grant", "req-7"}); err == nil || !strings.Contains(err.Error(), "空のラベル") {
		t.Fatal(err)
	}
}

func TestSelectCA(t *testing.T) {
	var cas []config.CA
	for _, label := range []string{"first", "second"} {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		cas = append(cas, config.CA{Label: label, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))})
	}
	first, second := cas[0].PublicKey, cas[1].PublicKey
	for _, tc := range []struct {
		name, pub, label, want, problem string
	}{
		{"public key alone is not a pair", "", "", "second", ""},
		{"wrong public key", second, "", "second", ""},
		{"multiple lines", "bad\n" + first, "", "second", ""},
		{"options", "restrict " + first, "", "second", ""},
		{"ambiguous", first, "", "", "--ca"},
		{"explicit choice", first, "first", "first", ""},
		{"no fallback on mismatch", second, "first", "", "公開鍵"},
		{"no fallback on missing key", "", "first", "", "first"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, ".config", "penelope-grant", "ca")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			for label, pub := range map[string]string{"first": tc.pub, "second": second} {
				path := filepath.Join(dir, label)
				if pub == "" {
					pub = first // Only the public half remains on this machine.
				} else if err := os.WriteFile(path, nil, 0000); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path+".pub", []byte(pub+" comment\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ca, path, err := selectCA(home, cas, tc.label, "linux")
			if tc.problem != "" {
				if err == nil || !strings.Contains(err.Error(), tc.problem) {
					t.Fatalf("expected %q, got %v", tc.problem, err)
				}
				return
			}
			if err != nil || ca.Label != tc.want || path != filepath.Join(dir, tc.want) {
				t.Fatal(ca.Label, path, err)
			}
		})
	}
}

func TestSigningPlatform(t *testing.T) {
	for _, tc := range []struct {
		kind, platform, connection string
		allowed                    bool
	}{
		{ssh.KeyAlgoED25519, "linux", "example", true},
		{ssh.KeyAlgoED25519, "darwin", "", false},
		{ssh.KeyAlgoSKECDSA256, "linux", "", false},
		{ssh.KeyAlgoSKECDSA256, "darwin", "example", false},
		{ssh.KeyAlgoSKECDSA256, "darwin", "", true},
	} {
		t.Setenv("SSH_CONNECTION", tc.connection)
		home := t.TempDir()
		ca := config.CA{Label: "demo", PublicKey: tc.kind + " example"}
		for _, path := range []string{filepath.Join(home, ".ssh", "id_ecdsa_sk_rk_demo"), filepath.Join(home, ".config", "penelope-grant", "ca", "demo")} {
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path+".pub", []byte(ca.PublicKey), 0600); err != nil {
				t.Fatal(err)
			}
		}
		_, path, err := selectCA(home, []config.CA{ca}, "demo", tc.platform)
		if (err == nil) != tc.allowed {
			t.Fatal(tc, err)
		}
		if tc.allowed && tc.platform == "darwin" && filepath.Base(path) != "id_ecdsa_sk_rk_demo" {
			t.Fatal(path)
		}
	}
}

func TestSingleConfiguredCAStillRequiresLocalKey(t *testing.T) {
	_, _, err := selectCA(t.TempDir(), []config.CA{{Label: "demo"}}, "", "linux")
	if err == nil || !strings.Contains(err.Error(), "この端末に CA がありません") {
		t.Fatal(err)
	}
}
