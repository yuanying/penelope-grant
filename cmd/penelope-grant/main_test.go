package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestListReadsConfigFromEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PENELOPE_GRANT_CONFIG", dir)
	err := run([]string{"list"})
	var e *os.PathError
	if !errors.As(err, &e) || e.Path != filepath.Join(dir, "grant.json") {
		t.Fatalf("expected to read grant.json under %s, got %v", dir, err)
	}
}

func TestConfigFlagOverridesEnvironment(t *testing.T) {
	t.Setenv("PENELOPE_GRANT_CONFIG", t.TempDir())
	dir := t.TempDir()
	err := run([]string{"--config", dir, "list"})
	var e *os.PathError
	if !errors.As(err, &e) || e.Path != filepath.Join(dir, "grant.json") {
		t.Fatalf("expected to read grant.json under %s, got %v", dir, err)
	}
}

func TestExecutableLinkUsesTargetCheckout(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(root, "bin", "penelope-grant")
	if err := os.WriteFile(exe, nil, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "penelope-grant")
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	if got := checkoutRoot(link); got != root {
		t.Fatalf("checkout = %q, want %q", got, root)
	}
}

func TestKubeArgsSelectResidentAndDuration(t *testing.T) {
	for _, tc := range []struct {
		args string
		want time.Duration
	}{{"kube repair --to iris", time.Hour}, {"kube repair --for 10m --to iris --plane beta", 10 * time.Minute}, {"revoke --kube repair --to iris", 0}} {
		k, err := parseKube(strings.Fields(tc.args), "")
		if err != nil || k.to != "iris" || k.permission != "repair" || k.duration != tc.want {
			t.Errorf("%s: %+v %v", tc.args, k, err)
		}
	}
}

func TestRejectAmbiguousKubeOperations(t *testing.T) {
	for _, args := range []string{"kube repair", "kube repair --to jade", "kube repair --to iris --to iris", "revoke --kube repair --to iris --for 1h", "revoke --kube repair --to iris extra"} {
		if _, err := parseKube(strings.Fields(args), "iris"); err == nil {
			t.Errorf("accepted %s", args)
		}
	}
}

func TestRejectAmbiguousNodeOperationsBeforeReadingConfig(t *testing.T) {
	for _, args := range []string{"deploy", "deploy alpha beta", "undeploy --all", "revoke", "revoke req-7 alpha"} {
		if err := run(append([]string{"--config", "missing"}, strings.Fields(args)...)); err == nil || !strings.Contains(err.Error(), "引数") {
			t.Errorf("%s: %v", args, err)
		}
	}
}
