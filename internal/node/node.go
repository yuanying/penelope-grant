// Package node manages one resident over the owner's direct SSH route.
package node

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/config"
	"github.com/yuanying/penelope-grant/internal/receipt"
	"golang.org/x/crypto/ssh"
)

type Session struct {
	Kube        *config.Kube
	Planes      []config.Target
	Agent       config.Agent
	CAs         []config.CA
	Store       receipt.Store
	Call        func(string, string, []byte) ([]byte, error)
	In          io.Reader
	Out         io.Writer
	ReadWebhook func() ([]byte, error)
	remote      func(config.Target, request) error
}

type request struct {
	Kube                           *config.Kube
	Issuer                         string
	Op, Agent, User, Admin, Target string
	Sources                        []string
	CAs                            []string
	Key                            string
	Since                          int64
	Notifier                       string
	Rotate                         bool
}

func ValidArgs(args []string) bool {
	if len(args) < 2 {
		return false
	}
	switch args[0] {
	case "deploy":
		return config.ValidName(args[1]) && (len(args) == 2 || len(args) == 3 && args[2] == "--rotate-webhook")
	case "undeploy", "notify-test", "deploy-issuer", "undeploy-issuer":
		return len(args) == 2 && config.ValidName(args[1])
	case "revoke":
		if args[1] != "--all" {
			return len(args) == 2 && access.ValidID(args[1]) && !strings.HasPrefix(args[1], "-")
		}
		for i, n := range args[2:] {
			if !config.ValidName(n) || slices.Contains(args[2:2+i], n) {
				return false
			}
		}
		return true
	}
	return false
}

var errKubeRequest = errors.New("kube の申請です。印が無ければ閉じています。発行役に届かない場合は復旧後に revoke ID で閉じてください")

func (s Session) Run(args []string) error {
	if !ValidArgs(args) {
		return errors.New("引数を確認してください")
	}
	if s.remote == nil {
		s.remote = s.connect
	}
	req := request{Op: args[0], Agent: s.Agent.Name, User: s.Agent.User}
	for _, ca := range s.CAs {
		req.CAs = append(req.CAs, ca.PublicKey)
	}
	if strings.HasSuffix(req.Op, "-issuer") {
		for _, t := range s.Planes {
			if t.Name == args[1] {
				req.Op = strings.TrimSuffix(req.Op, "-issuer")
				req.Issuer = issuer
				return s.issuer(t, req)
			}
		}
		return errors.New("発行役は登録済みの control plane にだけ配布できます")
	}
	names := args[1:]
	if req.Op == "deploy" {
		req.Notifier = notifier
		req.Rotate = len(args) == 3
		names = args[1:2]
	}
	var records []receipt.Record
	var result error
	if args[0] == "revoke" {
		if args[1] == "--all" {
			req.Op = "all"
			names = args[2:]
			if !s.Agent.SSH() {
				// No node accounts or SSH receipts; revoke the shared issuer CA below.
				names = nil
			} else {
				if len(names) == 0 {
					for _, t := range s.Agent.Targets {
						names = append(names, t.Name)
					}
				}
				// Snapshot before contacting nodes. An unreadable receipt must not prevent an emergency stop.
				records, result = s.Store.Open(s.Agent.Name)
			}
		} else {
			var err error
			names, records, err = s.lookup(args[1], &req)
			if errors.Is(err, errKubeRequest) {
				return err
			}
			if err == nil {
				err = config.CheckRequestKey(s.CAs, req.Key)
			}
			if err != nil {
				return fmt.Errorf("失効する鍵と対象を確認できません（revoke --all を検討）: %w", err)
			}
		}
	}
	result = errors.Join(result, s.targets(req, names, records))
	if req.Op == "all" {
		result = errors.Join(result, s.revokeIssuers(req, args[2:]))
	}
	return result
}

// RevokeCA uses the single-key revoke operation, never "all": the latter
// also adds every CA currently installed on the remote host.
func (s Session) RevokeCA(agents []config.Agent, label string, markers func([]config.Agent) error) error {
	i := slices.IndexFunc(s.CAs, func(c config.CA) bool { return c.Label == label })
	if i < 0 {
		return fmt.Errorf("未登録の CA: %q", label)
	}
	if s.remote == nil {
		s.remote = s.connect
	}
	req := request{Op: "revoke", Key: s.CAs[i].PublicKey}
	var result error
	for _, a := range agents {
		if !a.SSH() {
			continue
		}
		s.Agent = a
		req.Agent, req.User = a.Name, a.User
		var names []string
		for _, t := range a.Targets {
			names = append(names, t.Name)
		}
		records, err := s.Store.Open(a.Name)
		// Other CAs' certificates can still open a new session after the disconnect.
		records = slices.DeleteFunc(records, func(r receipt.Record) bool { return r.Spec.CA != req.Key })
		_, printErr := fmt.Fprintf(s.Out, "住人 %s\n", a.Name)
		result = errors.Join(result, err, printErr, s.targets(req, names, records))
	}
	result = errors.Join(result, s.revokeIssuers(req, nil))
	// Try every marker even if a compromised issuer could still reopen it.
	return errors.Join(result, markers(agents))
}

func (s Session) revokeIssuers(req request, names []string) error {
	var result error
	for _, t := range s.Planes {
		if s.Agent.SSH() && len(names) > 0 && !slices.Contains(names, t.Name) {
			continue
		}
		if err := s.issuer(t, req); err != nil {
			_, printErr := fmt.Fprintf(s.Out, "%s 発行の口: 閉じられない %q\n", t.Name, err.Error())
			result = errors.Join(result, printErr, fmt.Errorf("%s 発行の口: %w", t.Name, err))
		} else {
			_, printErr := fmt.Fprintf(s.Out, "%s 発行の口: 閉じた\n", t.Name)
			result = errors.Join(result, printErr)
		}
	}
	return result
}

func (s Session) targets(req request, names []string, records []receipt.Record) error {
	var result error
	closed := map[string]bool{}
	for _, name := range names {
		t, err := s.target(name)
		if err == nil {
			req.Admin, req.Target = t.Admin, t.Name
			req.Sources = sourceAddresses(t)
			err = s.remote(t, req)
		}
		if req.Op != "revoke" && req.Op != "all" {
			return err
		}
		if err != nil {
			_, printErr := fmt.Fprintf(s.Out, "%s: 閉じられない %q\n", name, err.Error())
			result = errors.Join(result, printErr, fmt.Errorf("%s: %w", name, err))
		} else {
			_, printErr := fmt.Fprintf(s.Out, "%s: 閉じた\n", name)
			result = errors.Join(result, printErr)
			closed[name] = true
		}
	}
	for _, r := range records {
		if _, err := s.hosts(r); err != nil {
			result = errors.Join(result, err)
			continue
		}
		if slices.ContainsFunc(r.Hosts, func(h access.Host) bool { return !closed[h.Name] }) {
			continue
		}
		r.State = "closed"
		result = errors.Join(result, s.Store.Save(r, false))
	}
	return result
}

func sourceAddresses(t config.Target) []string {
	var addresses []string
	for _, cidr := range t.Source {
		addr, _, _ := strings.Cut(cidr, "/")
		addresses = append(addresses, addr)
	}
	return addresses
}

func (s Session) issuer(t config.Target, req request) error {
	req.Agent, req.User, req.Target = "kube-issuer", config.IssuerUser, s.Kube.Cluster
	req.Admin, req.Kube = t.Admin, s.Kube
	req.Sources = sourceAddresses(t)
	return s.remote(t, req)
}

func (s Session) target(name string) (config.Target, error) {
	for _, t := range s.Agent.Targets {
		if t.Name == name {
			return t, nil
		}
	}
	return config.Target{}, fmt.Errorf("未登録の対象: %q", name)
}

// Never turn a receipt, much less a backend response, into an SSH endpoint.
func (s Session) hosts(r receipt.Record) ([]string, error) {
	if len(r.Hosts) == 0 || len(r.Spec.Principals) != len(r.Hosts) || r.Spec.ID != s.Agent.Name+"/"+r.ID {
		return nil, errors.New("控えの範囲が不正です")
	}
	var names []string
	for i, h := range r.Hosts {
		t, err := s.target(h.Name)
		if err != nil || h.User != s.Agent.User || t.Address != h.Address || t.Port != h.Port || !slices.Equal(t.HostKeys, h.HostKeys) || r.Spec.Principals[i] != s.Agent.Name+":"+h.Name || slices.Contains(names, h.Name) {
			return nil, fmt.Errorf("控えと対象の設定が違います: %q", h.Name)
		}
		names = append(names, h.Name)
	}
	return names, nil
}

func (s Session) lookup(id string, req *request) ([]string, []receipt.Record, error) {
	r, err := s.Store.Read(s.Agent.Name, id)
	if errors.Is(err, os.ErrNotExist) {
		data, err := s.Call("show", id, nil)
		if err != nil {
			return nil, nil, err
		}
		shown, err := access.Show(data, s.Agent, id)
		if err != nil {
			return nil, nil, err
		}
		if shown.Kind != "ssh" {
			return nil, nil, errKubeRequest
		}
		req.Key = shown.SSH.PublicKey
		req.Since = shown.Created.Unix()
		return shown.SSH.Targets, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if _, err := config.Key(r.Spec.PublicKey, ssh.KeyAlgoED25519); err != nil {
		return nil, nil, err
	}
	req.Key = r.Spec.PublicKey
	req.Since = r.Spec.From.Unix()
	names, err := s.hosts(r)
	return names, []receipt.Record{r}, err
}
