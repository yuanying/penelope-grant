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
			dir := filepath.Join(home, ".ssh")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			for label, pub := range map[string]string{"first": tc.pub, "second": second} {
				path := filepath.Join(dir, "id_ecdsa_sk_rk_"+label)
				if pub == "" {
					pub = first // Only the public half remains on this machine.
				} else if err := os.WriteFile(path, nil, 0000); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path+".pub", []byte(pub+" comment\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ca, path, err := selectCA(home, cas, tc.label)
			if tc.problem != "" {
				if err == nil || !strings.Contains(err.Error(), tc.problem) {
					t.Fatalf("expected %q, got %v", tc.problem, err)
				}
				return
			}
			if err != nil || ca.Label != tc.want || path != filepath.Join(dir, "id_ecdsa_sk_rk_"+tc.want) {
				t.Fatal(ca.Label, path, err)
			}
		})
	}
}

func TestSingleConfiguredCAStillRequiresLocalKey(t *testing.T) {
	_, _, err := selectCA(t.TempDir(), []config.CA{{Label: "demo"}}, "")
	if err == nil || !strings.Contains(err.Error(), "この端末に CA がありません") {
		t.Fatal(err)
	}
}
