package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
		fmt.Fprintf(os.Stderr, "失敗: %q\n", err.Error())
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
	label := flags.String("ca", "", "この Mac の CA ラベル（grant・kube のみ）")
	minutes := flags.Int("minutes", 0, "許す分数（省略時は申請と 120 の小さい方）")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "penelope-grant [オプション] list | grant ID | deny ID | deploy 対象 [--rotate-webhook] | notify-test 対象 | undeploy 対象 | deploy-issuer 対象 | undeploy-issuer 対象 | kube 権限 --to 住人 [--for 1h] [--plane 対象] | revoke ID | revoke --kube 権限 --to 住人 | revoke --all [対象…]")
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
	validOp := namedKube || nodeOp || op == "list" && flags.NArg() == 1 || (op == "grant" || op == "deny") && flags.NArg() == 2 && access.ValidID(id)
	if *dir == "" || !validOp || op != "grant" && (*minutes != 0 || op != "kube" && *label != "") {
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
		key, err := config.Key(ca.PublicKey, ssh.KeyAlgoSKECDSA256)
		if err != nil {
			return err
		}
		fp := ssh.FingerprintSHA256(key)
		fmt.Printf("CA %s %s %s\n", ca.Label, fp, cert.Expiry(rows, fp, time.Now()))
	}
	ks := kube.Session{Kube: cfg.Kube, Planes: cfg.ControlPlanes(), Out: os.Stdout}
	if op == "revoke" && strings.HasPrefix(id, "mac-") && cfg.Kube != nil {
		return ks.ByID(id, cfg.Agents, *agent)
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
		case "list":
			return ks.List()
		case "kube", "deploy-issuer", "undeploy-issuer":
		case "revoke":
			if id != "--all" {
				return errors.New("ssh を受けない住人の申請は取り消せません")
			}
		default:
			return fmt.Errorf("ssh を受けない住人には %s を使えません", op)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	store := filepath.Join(home, ".local", "state", "penelope-grant")
	client := access.Client{Agent: a, SSH: "/usr/bin/ssh"}
	s := grant.Session{Agent: a, In: os.Stdin, Out: os.Stdout, Call: client.Call, Store: receipt.Store(store)}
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
	if len(cfg.CAs) == 1 && *label == "" {
		*label = cfg.CAs[0].Label
	}
	i := slices.IndexFunc(cfg.CAs, func(c config.CA) bool { return c.Label == *label })
	if i < 0 {
		return errors.New("--ca でこの Mac のラベルを指定してください")
	}
	s.CA = cfg.CAs[i]
	keyPath := filepath.Join(home, ".ssh", "id_ecdsa_sk_rk_"+s.CA.Label)
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		return err
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(pub)
	if err != nil || len(options) != 0 || len(rest) != 0 || !bytes.Equal(ssh.MarshalAuthorizedKey(key), []byte(s.CA.PublicKey+"\n")) {
		return errors.New("この Mac の CA 公開鍵が設定と違います")
	}
	if strings.TrimSpace(os.Getenv("SSH_CONNECTION")) != "" {
		return errors.New("この Mac に直接ログインした端末から署名してください")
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
	s.Sign = cert.Keygen{Key: keyPath, Provider: "/usr/lib/ssh-keychain.dylib"}.Sign
	if op == "kube" {
		ks.In, ks.Out, ks.CA, ks.Check, ks.Sign = tty, tty, s.CA.PublicKey, s.Check, s.Sign
		return ks.Grant(k.permission, k.duration, k.plane)
	}
	return s.Grant(id, *minutes)
}

func revokeAll(selected config.Agent, agents []config.Agent, nodes func() error, markers func([]config.Agent) error) error {
	err := errors.Join(nodes(), markers(agents))
	if !selected.SSH() {
		for _, a := range agents {
			if a.SSH() {
				err = errors.Join(err, fmt.Errorf("ノードの ssh は閉じていない。同じ設定で続けて実行（--config を指定した場合は同じ指定を追加）: penelope-grant --agent %s revoke --all", a.Name))
			}
		}
	}
	return err
}
