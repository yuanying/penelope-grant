package main

import (
	"strings"
	"testing"
)

func TestUnavailableNodeOperationsNeverClaimSuccess(t *testing.T) {
	for _, op := range []string{"revoke", "deploy"} {
		if err := run([]string{op}); err == nil || !strings.Contains(err.Error(), "準備中") {
			t.Errorf("%s: %v", op, err)
		}
	}
}
