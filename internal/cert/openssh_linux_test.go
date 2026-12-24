//go:build openssh

package cert_test

import (
	"os/exec"
	"strings"
	"testing"
)

func TestOpenSSHReadsFileCertificates(t *testing.T) {
	for _, command := range []string{"", "issue iris repair 3600 file-20260101-abcd"} {
		f, s := testFile(t, testPhrase)
		s.Command = command
		if command != "" {
			s.Source = ""
			s.Principals = []string{"kube-issuer:demo"}
			s.ID = "kube/iris/file-20260101-abcd"
		}
		if err := unlock(t, &f, testPhrase); err != nil {
			t.Fatal(err)
		}
		line, err := f.Sign(s)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/usr/bin/ssh-keygen", "-L", "-f", "-")
		cmd.Stdin = strings.NewReader(line + "\n")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), s.ID) || !strings.Contains(string(out), command) {
			t.Fatalf("%s: %v", out, err)
		}
	}
}
