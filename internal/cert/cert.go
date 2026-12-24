// Package cert signs a fixed, already reviewed scope and checks the result.
package cert

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
	"golang.org/x/crypto/ssh"
)

type Spec struct {
	ID         string
	Principals []string
	Source     string
	Command    string `json:",omitempty"`
	PublicKey  string
	CA         string
	From       time.Time
	Before     time.Time
}

type Keygen struct {
	Key      string
	Provider string
}

func (k Keygen) Sign(s Spec) (string, error) {
	dir, err := os.MkdirTemp("", "penelope-grant-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "request")
	if err := os.WriteFile(path+".pub", []byte(s.PublicKey+"\n"), 0600); err != nil {
		return "", err
	}
	var args []string
	if k.Provider != "" {
		args = append(args, "-w", k.Provider)
	}
	// Absolute epoch seconds avoid locale, DST, and a moving relative deadline.
	args = append(args, "-s", k.Key, "-I", s.ID, "-n", strings.Join(s.Principals, ","),
		"-V", fmt.Sprintf("0x%x:0x%x", s.From.Unix(), s.Before.Unix()),
		"-O", "clear")
	if s.Command != "" {
		args = append(args, "-O", "force-command="+s.Command)
	} else {
		args = append(args, "-O", "permit-pty", "-O", "source-address="+s.Source)
	}
	args = append(args, path+".pub")
	cmd := exec.Command("/usr/bin/ssh-keygen", args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK=")
	// Output captures a bounded stderr excerpt on command failure, without
	// ever connecting the child's diagnostics directly to the terminal.
	if _, err := cmd.Output(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			detail := strings.TrimSpace(string(exit.Stderr))
			if detail != "" {
				return "", fmt.Errorf("ssh-keygen: %w: %.512q", err, detail)
			}
		}
		return "", fmt.Errorf("ssh-keygen: %w", err)
	}
	data, err := os.ReadFile(path + "-cert.pub")
	if err != nil {
		return "", err
	}
	// OpenSSH can append the local temporary path as a comment.
	line := strings.TrimSuffix(string(data), "\n")
	fields := strings.SplitN(line, " ", 3)
	if len(fields) < 2 || strings.ContainsAny(line, "\r\n") {
		return "", errors.New("証明書が一行の公開鍵ではありません")
	}
	return fields[0] + " " + fields[1], nil
}

func (s Spec) Verify(line string) error {
	key, err := config.Key(line, ssh.CertAlgoED25519v01)
	if err != nil {
		return err
	}
	critical := map[string]string{"source-address": s.Source}
	extensions := map[string]string{"permit-pty": ""}
	if s.Command != "" {
		critical = map[string]string{"force-command": s.Command}
		extensions = nil
	}
	c, ok := key.(*ssh.Certificate)
	if !ok || c.CertType != ssh.UserCert || c.KeyId != s.ID || c.Serial != 0 || len(c.Reserved) != 0 ||
		string(ssh.MarshalAuthorizedKey(c.Key)) != s.PublicKey+"\n" ||
		string(ssh.MarshalAuthorizedKey(c.SignatureKey)) != s.CA+"\n" ||
		len(s.Principals) == 0 || !slices.Equal(c.ValidPrincipals, s.Principals) ||
		c.ValidAfter != uint64(s.From.Unix()) || c.ValidBefore != uint64(s.Before.Unix()) ||
		!maps.Equal(c.CriticalOptions, critical) || !maps.Equal(c.Extensions, extensions) {
		return errors.New("証明書が確認した内容と一致しません")
	}
	checker := ssh.CertChecker{SupportedCriticalOptions: []string{"source-address", "force-command"}}
	return checker.CheckCert(s.Principals[0], c)
}
