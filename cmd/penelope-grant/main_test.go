package main

import (
	"strings"
	"testing"
	"time"
)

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
