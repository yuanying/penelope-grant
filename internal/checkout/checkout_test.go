package checkout_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/yuanying/penelope-grant/internal/checkout"
)

// Real git distinguishes ignored content from a checked-in grant.json; status
// alone cannot establish that the bytes being signed off on belong to HEAD.
func TestRequireCommittedConfigAtSigningTime(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if err := cmd.Run(); err != nil {
			t.Fatal(args, err)
		}
	}
	git("init", "-q")
	path := filepath.Join(dir, "grant.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("grant.json\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", ".gitignore")
	git("-c", "user.name=Tester", "-c", "user.email=test@example.com", "commit", "-q", "-m", "Ignore")
	if checkout.Inspect(dir).Matches([]byte("{}")) {
		t.Fatal("allowed ignored config")
	}
	git("add", "-f", "grant.json")
	git("-c", "user.name=Tester", "-c", "user.email=test@example.com", "commit", "-q", "-m", "Track")
	v := checkout.Inspect(dir)
	if !v.Matches([]byte("{}")) {
		t.Fatal("clean checkout rejected")
	}
	if v.Matches([]byte("[]")) {
		t.Fatal("allowed bytes outside commit")
	}
	if err := os.WriteFile(filepath.Join(dir, "extra"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if v.Matches([]byte("{}")) {
		t.Fatal("missed edit while confirming")
	}
}
