package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
)

func TestKubeOnlyEmergencyStopStillClosesIssuerAndAllMarkers(t *testing.T) {
	agents := []config.Agent{{Name: "jade"}, {Name: "iris", Kinds: []string{"ssh"}}}
	var closed []string
	err := revokeAll(agents[0], agents, func() error { closed = append(closed, "issuer"); return nil }, func(all []config.Agent) error {
		for _, a := range all {
			closed = append(closed, a.Name)
		}
		return nil
	})
	if strings.Join(closed, " ") != "issuer jade iris" || err == nil || !strings.Contains(err.Error(), "ノードの ssh は閉じていない") || !strings.Contains(err.Error(), "penelope-grant --agent iris revoke --all") {
		t.Fatal(closed, err)
	}
}

func TestEmergencyStopNamesOtherSSHResidentAndDistinguishesPartialFailure(t *testing.T) {
	agents := []config.Agent{{Name: "iris", Kinds: []string{"ssh"}}, {Name: "jade", Kinds: []string{"ssh"}}}
	for _, failure := range []error{nil, os.ErrPermission} {
		err := revokeAll(agents[0], agents, func() error { return failure }, func([]config.Agent) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "--agent jade revoke --all") {
			t.Fatalf("missing follow-up: %v", err)
		}
		lines := strings.Split(err.Error(), "\n")
		last := lines[len(lines)-1]
		if failure == nil && !strings.Contains(last, "すべて閉じた") || failure != nil && !strings.Contains(last, failure.Error()) {
			t.Fatal(last)
		}
	}
}

func TestRevokeCARejectsUnknownLabelAndAmbiguousScope(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PENELOPE_GRANT_CONFIG", dir)
	data, err := os.ReadFile("../../docs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "grant.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"revoke", "--ca", "unknown"}); err == nil || !strings.Contains(err.Error(), "未登録の CA") {
		t.Fatal(err)
	}
	for _, args := range []string{"revoke --ca", "revoke --ca unknown alpha", "--agent iris revoke --ca unknown", "--ca demo revoke --ca unknown"} {
		if err := run(strings.Fields(args)); err == nil || !strings.Contains(err.Error(), "引数") {
			t.Fatal(args, err)
		}
	}
}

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
