// Package grant orchestrates an interactive decision on the owner's terminal.
package grant

import (
	"bufio"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/cert"
	"github.com/yuanying/penelope-grant/internal/config"
	"github.com/yuanying/penelope-grant/internal/receipt"
	"golang.org/x/crypto/ssh"
)

type Session struct {
	Agent       config.Agent
	CA          config.CA
	CAs         []config.CA
	Unlock      func() error
	Store       receipt.Store
	In          io.Reader
	Out         io.Writer
	GrantKube   func(access.Request, time.Duration) (access.Response, error)
	ShowMarkers func(io.Writer) error
	Call        func(op, id string, input []byte) ([]byte, error)
	Check       func() error
	Sign        func(cert.Spec) (string, error)
}

func (s Session) List() error {
	// Even an unavailable backend must not hide a possibly delivered grant.
	if err := s.Store.ShowOpen(s.Out, ""); err != nil {
		return err
	}
	if !s.Agent.SSH() {
		return nil
	}
	data, err := s.Call("list", "", nil)
	if err != nil {
		return err
	}
	requests, err := access.List(data, s.Agent)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(s.Out, "%s: %d 件\n", s.Agent.Name, len(requests)); err != nil {
		return err
	}
	for _, r := range requests {
		if r.Kind != "ssh" && r.Kind != "kube" {
			if _, err := fmt.Fprintf(s.Out, "%s: この版では読めない種類です。penelope-grant を更新してください\n", r.ID); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(s.Out, "%s %s %s %d 分 申請期限 %s 理由（未確認）%q\n", r.ID, r.Status, subject(r), r.Minutes, r.Expires.Local().Format(time.RFC3339), r.Reason); err != nil {
			return err
		}
	}
	return nil
}

func subject(r access.Request) string {
	if r.Kind == "kube" {
		return "kube " + r.Kube.Permission
	}
	return fmt.Sprintf("ssh %q", r.SSH.Targets)
}

func (s Session) pending(id string) (access.Request, error) {
	data, err := s.Call("show", id, nil)
	if err != nil {
		return access.Request{}, err
	}
	return access.Pending(data, s.Agent, id, time.Now())
}

func (s Session) answer() (string, error) {
	line, err := bufio.NewReader(s.In).ReadString('\n')
	if err != nil {
		return "", errors.New("入力を中止しました")
	}
	return strings.TrimSpace(line), nil
}

func (s Session) Deny(id string) error {
	r, err := s.pending(id)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(s.Out, "%s/%s %s 理由（未確認）%q\n断る理由（住人に渡ります）: ", s.Agent.Name, id, subject(r), r.Reason); err != nil {
		return err
	}
	reason, err := s.answer()
	if err != nil {
		return err
	}
	if reason == "" || !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > 2000 {
		return errors.New("断る理由は 1〜2000 文字です")
	}
	return s.respond(r, access.Response{Version: 1, ID: id, Kind: r.Kind, Decision: "denied", Reason: reason})
}

// The relay already replays the same bytes across control planes. For a
// direct connection retain the existing single retry on uncertain delivery.
func (s Session) respond(r access.Request, reply access.Response) error {
	body, err := json.Marshal(reply)
	if err != nil {
		return err
	}
	for range 2 {
		var data []byte
		data, err = s.Call("respond", r.ID, body)
		if err == nil {
			if access.Confirmed(data, r, reply) {
				return nil
			}
			err = errors.New("応答後の申請が一致しません")
		}
		if route := s.Agent.Requests; route != nil && (route.Destination == "" || access.Code(err) != 1) {
			return err
		}
	}
	return fmt.Errorf("再送後も結果を確認できません: %w", err)
}

func (s Session) Grant(id string, minutes int) error {
	r, err := s.pending(id)
	if err != nil {
		return err
	}
	if minutes == 0 {
		minutes = r.Minutes
		if r.Kind == "ssh" {
			minutes = min(120, minutes)
		}
	}
	if minutes < 10 || minutes > r.Minutes {
		return errors.New("時間は 10 分以上、申請した長さ以下にしてください")
	}
	if r.Kind == "kube" {
		reply, err := s.GrantKube(r, time.Duration(minutes)*time.Minute)
		if err != nil {
			return err
		}
		if err := s.respond(r, reply); err != nil {
			return fmt.Errorf("渡したが応答を確認できません。再発行せず penelope-grant --agent %s revoke %s で閉じてください: %w", r.Agent, r.ID, err)
		}
		return nil
	}
	if err := config.CheckRequestKey(s.CAs, r.SSH.PublicKey); err != nil {
		return err
	}
	targets, err := resolve(s.Agent, r.SSH.Targets)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	p := cert.Spec{ID: s.Agent.Name + "/" + r.ID, PublicKey: r.SSH.PublicKey, CA: s.CA.PublicKey, Source: strings.Join(targets[0].Source, ","), From: now.Add(-5 * time.Minute), Before: now.Add(time.Duration(minutes) * time.Minute)}
	reply := access.Response{Version: 1, ID: id, Kind: r.Kind, Decision: "granted", Before: p.Before, SSH: &access.SSHGrant{}}
	for _, t := range targets {
		p.Principals = append(p.Principals, s.Agent.Name+":"+t.Name)
		reply.SSH.Hosts = append(reply.SSH.Hosts, access.Host{Name: t.Name, Address: t.Address, Port: t.Port, User: s.Agent.User, HostKeys: t.HostKeys})
		for _, rule := range t.Rules {
			if !slices.Contains(reply.Rules, rule) {
				reply.Rules = append(reply.Rules, rule)
			}
		}
	}
	if err := s.confirm(r, p, targets, minutes); err != nil {
		return err
	}
	if s.Unlock != nil {
		if err := s.Unlock(); err != nil {
			return err
		}
	}
	// A checkout or the request can change while the prompt is open.
	if err := s.Check(); err != nil {
		return err
	}
	if !time.Now().Before(r.Expires) || !time.Now().Before(p.Before) {
		return errors.New("確認中に期限を過ぎました")
	}
	rec := receipt.Record{Agent: s.Agent.Name, ID: id, Spec: p, Hosts: reply.SSH.Hosts, State: "uncertain"}
	if err := s.Store.Save(rec, true); err != nil {
		return fmt.Errorf("署名前の控えを作れません（重複も不可）: %w", err)
	}
	if err := s.deliver(r, rec, reply); err != nil {
		return fmt.Errorf("未確定（渡った扱い）: %w", err)
	}
	if _, err := fmt.Fprintln(s.Out, "渡した", p.ID); err != nil {
		return err
	}
	return nil
}

func resolve(a config.Agent, names []string) ([]config.Target, error) {
	var result []config.Target
	for _, n := range names {
		i := slices.IndexFunc(a.Targets, func(t config.Target) bool { return t.Name == n })
		if i < 0 {
			return nil, fmt.Errorf("未登録の対象: %q", n)
		}
		t := a.Targets[i]
		if len(names) > 1 && (t.Group == "single" || len(result) > 0 && t.Group != result[0].Group) {
			return nil, errors.New("単独の対象または組の異なる対象を一緒には許可できません")
		}
		result = append(result, t)
	}
	return result, nil
}

func (s Session) confirm(r access.Request, p cert.Spec, targets []config.Target, minutes int) error {
	key, err := config.Key(p.PublicKey, ssh.KeyAlgoED25519)
	if err != nil {
		return err
	}
	var view strings.Builder
	fmt.Fprintf(&view, "署名する中身（user / permit-pty のみ）\n  ID %s  CA %s  専用ユーザー %s\n", p.ID, s.CA.Label, s.Agent.User)
	for i, t := range targets {
		fmt.Fprintf(&view, "  対象 %s (%s:%d)\n  警告 %s\n  決まり %q\n", p.Principals[i], t.Address, t.Port, t.Warning, t.Rules)
	}
	fmt.Fprintf(&view, "  期間 %s から %s まで（%d 分、開始は 5 分前）\n  鍵 %s\n  送り元 %s\n", p.From.Local().Format(time.RFC3339), p.Before.Local().Format(time.RFC3339), minutes, ssh.FingerprintSHA256(key), p.Source)
	view.WriteString(r.Explanation())
	if err := s.Store.ShowOpen(&view, s.Agent.Name); err != nil {
		return err
	}
	if s.ShowMarkers != nil {
		if err := s.ShowMarkers(&view); err != nil {
			view.WriteString("kube の印の状態が分からない\n")
		}
	}
	fmt.Fprintf(&view, "署名する場合だけ申請 ID %s を入力: ", r.ID)
	if _, err := io.WriteString(s.Out, view.String()); err != nil {
		return err
	}
	answer, err := s.answer()
	if err != nil || answer != r.ID {
		return errors.New("署名を中止しました")
	}
	return nil
}

func (s Session) deliver(r access.Request, rec receipt.Record, reply access.Response) error {
	line, err := s.Sign(rec.Spec)
	if err != nil {
		return err
	}
	if err := rec.Spec.Verify(line); err != nil {
		return err
	}
	rec.Certificate = line
	if err := s.Store.Save(rec, false); err != nil {
		return err
	}
	if !time.Now().Before(r.Expires) {
		return errors.New("署名中に申請期限を過ぎました")
	}
	reply.SSH.Certificate = line
	if err := s.respond(r, reply); err != nil {
		return err
	}
	rec.State = "delivered"
	return s.Store.Save(rec, false)
}
