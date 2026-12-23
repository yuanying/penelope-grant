package node

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
)

//go:embed remote.py
var script string

//go:embed issuer.py
var issuer string

//go:embed notify.py
var notifier string

// Only this constant passes through the remote shell. Program and parameters
// occupy separate JSON lines on the authenticated channel, never argv.
const bootstrap = `sudo -n /usr/bin/python3 -I -u -c 'import sys,json; exec(json.loads(sys.stdin.readline()))'`

func (s Session) connect(t config.Target, req request) error {
	known, err := os.CreateTemp("/tmp", "grant-host-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(known.Name()) }()
	for _, k := range t.HostKeys {
		if _, err := fmt.Fprintln(known, "target", k); err != nil {
			_ = known.Close()
			return err
		}
	}
	if err := known.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ssh := func(command string) *exec.Cmd {
		return exec.CommandContext(ctx, "/usr/bin/ssh", "-F", "/dev/null", "-T", "-a", "-S", "none",
			"-oBatchMode=yes", "-oConnectTimeout=10", "-oServerAliveInterval=10", "-oServerAliveCountMax=2",
			"-oClearAllForwardings=yes", "-oStrictHostKeyChecking=yes", "-oGlobalKnownHostsFile=/dev/null",
			"-oUserKnownHostsFile="+known.Name(), "-oHostKeyAlias=target", "-oUpdateHostKeys=no",
			"-p", strconv.Itoa(int(t.Port)), "-l", t.Admin, t.Address, command)
	}
	cmd := ssh(bootstrap)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Closing stdin without commit is an explicit request to roll back. Wait
	// for rollback even if the operator cancelled or the probe failed.
	err = s.exchange(t, req, in, out, func() error {
		if err := ssh("sudo -n true").Run(); err != nil {
			return fmt.Errorf("管理用の新しい SSH が通りません: %w", err)
		}
		return nil
	})
	_ = in.Close()
	_, _ = io.Copy(io.Discard, out)
	return errors.Join(err, cmd.Wait())
}

func (s Session) exchange(t config.Target, req request, in io.Writer, out io.Reader, probe func() error) error {
	send := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = in.Write(append(b, '\n'))
		return err
	}
	if err := send(script); err != nil {
		return err
	}
	if err := send(req); err != nil {
		return err
	}
	next := "done"
	if req.Op == "deploy" || req.Op == "undeploy" {
		next = "plan"
	}
	scanner := bufio.NewScanner(out)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		var msg struct {
			Event string
			Lines []string
		}
		if err := json.Unmarshal(scanner.Bytes(), &msg, json.RejectUnknownMembers(true)); err != nil {
			return err
		}
		if msg.Event == "webhook" && req.Kube == nil && req.Op == "deploy" && next == "probe" && s.ReadWebhook != nil {
			secret, err := s.ReadWebhook()
			if err != nil || send(string(secret)) != nil {
				return errors.New("通知用 URL を渡せません")
			}
			s.ReadWebhook = nil
			continue
		}
		if msg.Event == "error" {
			return errors.New(strings.Join(msg.Lines, "; "))
		}
		if msg.Event != next && msg.Event != "report" {
			return errors.New("ノードの応答順が不正です")
		}
		var view bytes.Buffer
		if msg.Event == "plan" {
			fmt.Fprintf(&view, "%s %s (%s@%s:%d)\n", req.Op, t.Name, t.Admin, t.Address, t.Port)
		}
		for _, line := range msg.Lines {
			fmt.Fprintf(&view, "  %q\n", line)
		}
		if msg.Event == "plan" {
			fmt.Fprintf(&view, "実行する場合だけ対象名 %s を入力: ", t.Name)
		}
		if _, err := view.WriteTo(s.Out); err != nil {
			return err
		}
		switch msg.Event {
		case "plan":
			answer, err := bufio.NewReader(s.In).ReadString('\n')
			if err != nil || strings.TrimSpace(answer) != t.Name {
				return errors.New("変更を中止しました")
			}
			if err := send("apply"); err != nil {
				return err
			}
			next = "probe"
		case "probe":
			if err := probe(); err != nil {
				return err
			}
			if err := send("commit"); err != nil {
				return err
			}
			next = "done"
		case "done":
			return nil
		}
	}
	return errors.Join(errors.New("ノードの完了を確認できません。管理用 SSH・ホスト鍵・sudo とノードの状態を確認してください"), scanner.Err())
}
