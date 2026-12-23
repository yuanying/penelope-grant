package main

import (
	"strings"
	"testing"
)

func TestRejectAmbiguousNodeOperationsBeforeReadingConfig(t *testing.T) {
	for _, args := range []string{"deploy", "deploy alpha beta", "undeploy --all", "revoke", "revoke req-7 alpha"} {
		if err := run(append([]string{"--config", "missing"}, strings.Fields(args)...)); err == nil || !strings.Contains(err.Error(), "引数") {
			t.Errorf("%s: %v", args, err)
		}
	}
}
