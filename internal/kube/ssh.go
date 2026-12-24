package kube

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
	"golang.org/x/crypto/ssh"
)

// Bound the in-memory reply even if a remote command misbehaves.
type replyBuffer struct{ body bytes.Buffer }

func (b *replyBuffer) Write(p []byte) (int, error) {
	if b.body.Len()+len(p) > 4<<20 {
		return 0, io.ErrShortBuffer
	}
	return b.body.Write(p)
}

// Never forward errors or diagnostics from either end of the token path.
func (s Session) ssh(timeout time.Duration, args []string, input []byte) ([]byte, int) {
	args = append([]string{"-T", "-a", "-S", "none", "-oBatchMode=yes", "-oConnectTimeout=10", "-oClearAllForwardings=yes", "-oStrictHostKeyChecking=yes"}, args...)
	if s.run != nil {
		return s.run(timeout, args, input)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh", args...)
	cmd.Stdin = bytes.NewReader(input)
	var out replyBuffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, 255
		} // SSH transport timeout, not a local setup error.
		if exit, ok := err.(*exec.ExitError); ok {
			return out.body.Bytes(), exit.ExitCode()
		}
		return nil, -1
	}
	return out.body.Bytes(), 0
}

const program = "sudo -n /etc/ssh/penelope-grant/penelope-issuer/issuer "

// Admin runs a request on a control plane using the same pinned route as delivery.
func (s Session) Admin(t config.Target, command string, input []byte) ([]byte, int) {
	return s.plane(t, command, input, nil, "")
}

// The admin route and the certificate-only route pin the same host keys.
func (s Session) plane(t config.Target, command string, input []byte, key *pem.Block, certificate string) ([]byte, int) {
	dir, err := os.MkdirTemp("/tmp", "grant-plane-")
	if err != nil {
		return nil, -1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	var hosts bytes.Buffer
	for _, k := range t.HostKeys {
		fmt.Fprintln(&hosts, "target", k)
	}
	if os.WriteFile(dir+"/hosts", hosts.Bytes(), 0600) != nil {
		return nil, -1
	}
	args := []string{"-F", "/dev/null", "-oGlobalKnownHostsFile=/dev/null", "-oUserKnownHostsFile=" + dir + "/hosts", "-oHostKeyAlias=target", "-oUpdateHostKeys=no", "-p", strconv.Itoa(int(t.Port))}
	if key == nil {
		return s.ssh(time.Minute, append(args, "-l", t.Admin, t.Address, command), input)
	}
	path := dir + "/issue"
	if os.WriteFile(path, pem.EncodeToMemory(key), 0600) != nil || os.WriteFile(path+"-cert.pub", []byte(certificate+"\n"), 0600) != nil {
		return nil, -1
	}
	args = append(args, "-oIdentityAgent=none", "-oIdentitiesOnly=yes", "-i", path, "-l", config.IssuerUser, t.Address, "false")
	return s.ssh(25*time.Second, args, nil)
}

func (s Session) destination(t config.Target) string {
	if s.Agent.Destination == "" {
		return t.Name
	}
	return s.Agent.Destination
}

func (s Session) kubectl(t config.Target, input []byte, args ...string) bool {
	var cmd []string
	// sshd may provide a socket, which kubectl cannot reopen via /dev/stdin.
	if input != nil {
		cmd = append(cmd, "cat", "|")
	}
	cmd = append(cmd, s.Agent.Kubectl...)
	cmd = append(cmd, "-n", s.Agent.Namespace)
	cmd = append(cmd, args...)
	if s.Agent.Destination == "" {
		_, code := s.plane(t, strings.Join(cmd, " "), input, nil, "")
		return code == 0
	}
	_, code := s.ssh(time.Minute, append([]string{s.Agent.Destination}, cmd...), input)
	return code == 0
}

// A nil value removes this key only. The probe runs the same merge on the
// server without persisting anything or needing the token in advance.
func (s Session) patch(t config.Target, p config.Permission, value []byte, probe bool) bool {
	args := []string{"patch", "secret", p.Secret, "--type=merge", "--patch-file=/dev/stdin", "-o", "name"}
	if probe {
		value = []byte{} // Adding a key tests a write even when the Secret is empty.
		args = append(args, "--dry-run=server")
	}
	var data any
	if value != nil {
		data = value
	}
	body, err := json.Marshal(map[string]any{"data": map[string]any{p.Name: data}})
	return err == nil && s.kubectl(t, body, args...)
}

func (s Session) notify(t config.Target) {
	if s.Agent.Pod == "" {
		_, _ = fmt.Fprintln(s.Out, "ファイルへの反映に長くて 90 秒かかります")
		return
	}
	if !s.kubectl(t, nil, "annotate", "pod", s.Agent.Pod, "--overwrite", fmt.Sprintf("penelope-grant/refresh=%d", time.Now().UnixNano())) {
		_, _ = fmt.Fprintln(s.Out, "Pod の更新通知に失敗。ファイルへの反映に約 90 秒かかります")
	}
}

func disposable() (ssh.PublicKey, *pem.Block, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	key, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, nil, err
	}
	public, err := ssh.NewPublicKey(pub)
	return public, key, err
}
