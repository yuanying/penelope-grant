package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/cert"
	"github.com/yuanying/penelope-grant/internal/checkout"
	"github.com/yuanying/penelope-grant/internal/config"
	"github.com/yuanying/penelope-grant/internal/grant"
	"github.com/yuanying/penelope-grant/internal/kube"
	"github.com/yuanying/penelope-grant/internal/node"
	"github.com/yuanying/penelope-grant/internal/receipt"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		// Errors can contain paths or untrusted JSON fragments.
		for _, line := range strings.Split(err.Error(), "\n") {
			fmt.Fprintf(os.Stderr, "失敗: %q\n", line)
		}
		os.Exit(access.Code(err))
	}
}

func checkoutRoot(exe string) string {
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return ""
	}
	return filepath.Dir(filepath.Dir(resolved))
}

func run(args []string) error {
	flags := flag.NewFlagSet("penelope-grant", flag.ContinueOnError)
	dir := flags.String("config", "", "設定リポジトリのルート（省略時は PENELOPE_GRANT_CONFIG、いずれか必須）")
	agent := flags.String("agent", "", "住人名（複数なら必須）")
	var label string
	flags.Func("ca", "署名する CA の `ラベル`（grant・kube でこの端末の候補が複数なら必須）", func(value string) error {
		if value == "" {
			return errors.New("空のラベルは指定できません")
		}
		label = value
		return nil
	})
	minutes := flags.Int("minutes", 0, "許す分数（省略時は申請の長さ。SSH の既定は最長 120 分）")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "penelope-grant [オプション] list | grant ID | deny ID | deploy 対象 [--rotate-webhook] | notify-test 対象 | undeploy 対象 | deploy-issuer 対象 | undeploy-issuer 対象 | kube 権限 --to 住人 [--for 1h] [--plane 対象] | revoke ID | revoke --kube 権限 --to 住人 | revoke --all [対象…] | revoke --ca ラベル")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		*dir = os.Getenv("PENELOPE_GRANT_CONFIG")
	}
	op, id := flags.Arg(0), flags.Arg(1)
	var built, code checkout.Version
	if exe, err := os.Executable(); err == nil {
		if root := checkoutRoot(exe); root != "" {
			built, code = checkout.Build(root), checkout.Inspect(root)
		}
	}
	settings := checkout.Inspect(*dir)
	fmt.Printf("コード %s\n設定 %s\n", built, settings)
	if built != code {
		fmt.Println("コードの checkout（ビルド時と相違）", code)
	}
	nodeOp := node.ValidArgs(flags.Args())
	namedKube := op == "kube" || op == "revoke" && id == "--kube"
	var k kubeArgs
	if namedKube {
		var err error
		k, err = parseKube(flags.Args(), *agent)
		if err != nil {
			flags.Usage()
			return err
		}
		*agent = k.to
	}
	oneCA := op == "revoke" && id == "--ca" && flags.NArg() == 3 && config.ValidName(flags.Arg(2))
	if oneCA {
		flags.Visit(func(f *flag.Flag) {
			if f.Name != "config" {
				oneCA = false
			}
		})
	}
	validOp := oneCA || namedKube || nodeOp || op == "list" && flags.NArg() == 1 || (op == "grant" || op == "deny") && flags.NArg() == 2 && access.ValidID(id)
	if *dir == "" || !validOp || op != "grant" && (*minutes != 0 || op != "kube" && label != "") {
		flags.Usage()
		return errors.New("引数を確認してください")
	}
	path := filepath.Join(*dir, "grant.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cfg, err := config.Decode(data)
	if err != nil {
		return err
	}
	rows := cert.Identities()
	for _, ca := range cfg.CAs {
		key, err := config.Key(ca.PublicKey, ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoED25519)
		if err != nil {
			return err
		}
		fp := ssh.FingerprintSHA256(key)
		var expiry string
		if ca.File() {
			expiry = cert.Remaining(ca.Until(), time.Now())
		} else {
			expiry = cert.Expiry(rows, fp, time.Now())
		}
		fmt.Printf("CA %s %s %s\n", ca.Label, fp, expiry)
	}
	ks := kube.Session{Kube: cfg.Kube, Planes: cfg.ControlPlanes(), Out: os.Stdout}
	home, homeErr := os.UserHomeDir()
	store := receipt.Store(filepath.Join(home, ".local", "state", "penelope-grant"))
	if nodeOp && op == "revoke" && id != "--all" && cfg.Kube != nil {
		if homeErr != nil {
			return homeErr
		}
		ks.Store = store
		if handled, err := ks.RevokeID(id, cfg.Agents, *agent); err != nil || handled {
			return err
		}
	}
	if oneCA {
		if homeErr != nil {
			return homeErr
		}
		n := node.Session{Kube: cfg.Kube, Planes: ks.Planes, CAs: cfg.CAs, Out: os.Stdout, Store: store}
		return n.RevokeCA(cfg.Agents, flags.Arg(2), ks.RevokeAll)
	}
	a, err := cfg.Select(*agent)
	if err != nil {
		return err
	}
	ks.Agent = a
	if namedKube && op == "revoke" {
		return ks.Revoke(k.permission)
	}
	if !a.SSH() {
		switch op {
		case "list", "kube", "deploy-issuer", "undeploy-issuer":
		case "revoke":
			if id != "--all" {
				return errors.New("ssh を受けない住人の申請は取り消せません")
			}
		default:
			return fmt.Errorf("ssh を受けない住人には %s を使えません", op)
		}
	}
	if homeErr != nil {
		return homeErr
	}
	ks.Store = store
	client := access.Client{Agent: a, SSH: "/usr/bin/ssh", Planes: ks.Planes, Plane: ks.Admin}
	s := grant.Session{Agent: a, CAs: cfg.CAs, In: os.Stdin, Out: os.Stdout, Call: client.Call, Store: store}
	if nodeOp {
		n := node.Session{Kube: cfg.Kube, Planes: cfg.ControlPlanes(), Agent: a, CAs: cfg.CAs, Call: s.Call, Store: s.Store, Out: os.Stdout}
		if op != "revoke" {
			if !built.Clean() || !settings.Matches(data) {
				return errors.New("配布には確認済みのコードと設定の版が必要です")
			}
			tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
			if err != nil {
				return errors.New("確認用の端末がありません")
			}
			defer func() { _ = tty.Close() }()
			n.In, n.Out = tty, tty
			n.ReadWebhook = func() ([]byte, error) {
				if _, err := fmt.Fprint(tty, "Slack Incoming Webhook URL（非表示）: "); err != nil {
					return nil, err
				}
				value, err := term.ReadPassword(int(tty.Fd()))
				_, newlineErr := fmt.Fprintln(tty)
				return value, errors.Join(err, newlineErr)
			}
		}
		if op == "revoke" && id == "--all" {
			return revokeAll(a, cfg.Agents, func() error { return n.Run(flags.Args()) }, ks.RevokeAll)
		}
		return n.Run(flags.Args())
	}
	switch op {
	case "list":
		return errors.Join(s.List(), ks.List())
	case "deny":
		if err := s.Deny(id); err != nil {
			return err
		}
		fmt.Println("断りました", id)
		return nil
	}
	s.Check = func() error {
		if !built.Clean() || !settings.Matches(data) {
			return errors.New("版が不明・未コミット・変更あり。両方の checkout とビルドを確認してください")
		}
		return nil
	}
	if err := s.Check(); err != nil {
		return err
	}
	var keyPath string
	s.CA, keyPath, err = selectCA(home, cfg.CAs, label, runtime.GOOS)
	if err != nil {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("確認用の端末がありません")
	}
	defer func() { _ = tty.Close() }()
	if _, err := fmt.Fprintf(tty, "署名時の版: コード %s / 設定 %s\n", built, settings); err != nil {
		return err
	}
	s.In, s.Out = tty, tty
	if s.CA.File() {
		file := cert.FileCA{Path: keyPath, PublicKey: s.CA.PublicKey, Until: s.CA.Until(), TTY: tty}
		defer file.Close()
		s.Unlock, s.Sign = file.Unlock, file.Sign
	} else {
		s.Sign = cert.Keygen{Key: keyPath, Provider: "/usr/lib/ssh-keychain.dylib"}.Sign
	}
	ks.Unlock = s.Unlock
	ks.In, ks.Out, ks.CA, ks.Check, ks.Sign = tty, tty, s.CA, s.Check, s.Sign
	if op == "kube" {
		return ks.Grant(k.permission, k.duration, k.plane)
	}
	s.GrantKube = ks.GrantRequest
	s.ShowMarkers = func(w io.Writer) error { ks.Out = w; return ks.List() }
	return s.Grant(id, *minutes)
}

func selectCA(home string, cas []config.CA, label, platform string) (config.CA, string, error) {
	var selected config.CA
	var keyPath string
	var labels []string
	for _, ca := range cas {
		if label != "" && ca.Label != label {
			continue
		}
		path, err := localCAKey(home, ca, platform)
		if label != "" && err != nil {
			return config.CA{}, "", err
		}
		if err == nil {
			selected, keyPath = ca, path
			labels = append(labels, ca.Label)
		}
	}
	switch len(labels) {
	case 0:
		if label != "" {
			return config.CA{}, "", errors.New("--ca のラベルが設定にありません")
		}
		return config.CA{}, "", errors.New("この端末に CA がありません。鍵の参照と公開鍵を確認してください")
	case 1:
		if !selected.File() && strings.TrimSpace(os.Getenv("SSH_CONNECTION")) != "" {
			return config.CA{}, "", errors.New("この Mac に直接ログインした端末から署名してください")
		}
		return selected, keyPath, nil
	default:
		return config.CA{}, "", fmt.Errorf("--ca でラベルを指定してください（候補: %s）", strings.Join(labels, ", "))
	}
}

func localCAKey(home string, ca config.CA, platform string) (string, error) {
	var path string
	switch {
	case platform == "linux" && ca.File():
		path = filepath.Join(home, ".config", "penelope-grant", "ca", ca.Label)
	case platform == "darwin" && strings.HasPrefix(ca.PublicKey, ssh.KeyAlgoSKECDSA256+" "):
		path = filepath.Join(home, ".ssh", "id_ecdsa_sk_rk_"+ca.Label)
	default:
		return "", fmt.Errorf("CA %s はこの OS で使えません", ca.Label)
	}
	ref, err := os.Stat(path)
	if err != nil || !ref.Mode().IsRegular() {
		return "", fmt.Errorf("CA %s の鍵の参照がありません", ca.Label)
	}
	pub, err := os.Stat(path + ".pub")
	if err != nil || !pub.Mode().IsRegular() || os.SameFile(ref, pub) {
		return "", fmt.Errorf("CA %s の公開鍵がありません", ca.Label)
	}
	data, err := os.ReadFile(path + ".pub")
	if err != nil {
		return "", err
	}
	// The config already validated the canonical type and base64. Allow a trailing comment only.
	line := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	fields := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' })
	if strings.ContainsAny(line, "\r\n") || len(fields) < 2 || fields[0]+" "+fields[1] != ca.PublicKey {
		return "", fmt.Errorf("CA %s の公開鍵が設定と違います", ca.Label)
	}
	return path, nil
}

func revokeAll(selected config.Agent, agents []config.Agent, nodes func() error, markers func([]config.Agent) error) error {
	err := errors.Join(nodes(), markers(agents))
	var warnings []string
	for _, a := range agents {
		if a.SSH() && a.Name != selected.Name {
			warnings = append(warnings, fmt.Sprintf("%s のノードの ssh は閉じていない。同じ設定で続けて実行（--config を指定した場合は同じ指定を追加）: penelope-grant --agent %s revoke --all", a.Name, a.Name))
		}
	}
	if err != nil {
		warnings = append(warnings, "閉じられないものがある: "+strings.ReplaceAll(err.Error(), "\n", "、"))
	} else if len(warnings) > 0 {
		warnings = append(warnings, selected.Name+" の分は、指定した対象と発行の口・印がすべて閉じた。ほかの住人は閉じていない")
	} else {
		return nil
	}
	return errors.New(strings.Join(warnings, "\n"))
}
