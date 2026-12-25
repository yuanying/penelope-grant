// Package kube delivers short-lived grants and tracks them by issuer markers.
package kube

import (
	"bufio"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/cert"
	"github.com/yuanying/penelope-grant/internal/config"
	"github.com/yuanying/penelope-grant/internal/receipt"
	"golang.org/x/crypto/ssh"
)

type Session struct {
	Store  receipt.Store
	Agent  config.Agent
	Kube   *config.Kube
	Planes []config.Target
	In     io.Reader
	Out    io.Writer
	CA     config.CA
	Check  func() error
	Unlock func() error
	Sign   func(cert.Spec) (string, error)
	run    func(time.Duration, []string, []byte) ([]byte, int)
}

func (s Session) permission(name string) (config.Permission, error) {
	if s.Kube != nil {
		for _, p := range s.Kube.Permissions {
			if p.Agent == s.Agent.Name && p.Name == name {
				return p, nil
			}
		}
	}
	return config.Permission{}, errors.New("住人と権限の組が設定にありません")
}

// Check the wire format, not JWT authenticity (that belongs to the API server).
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

type issued struct {
	Token   string    `json:"token"`
	Expires time.Time `json:"expires"`
	TokenID string    `json:"token_id"`
}

func (s Session) GrantRequest(r access.Request, duration time.Duration) (access.Response, error) {
	if r.Agent != s.Agent.Name || strings.HasPrefix(r.ID, "-") {
		return access.Response{}, errors.New("申請の住人か ID が不正です")
	}
	exists, err := s.hasReceipt(r.Agent, r.ID)
	if err != nil {
		return access.Response{}, err
	}
	if exists {
		return access.Response{}, errors.New("同じ ID の SSH の控えがあります")
	}
	return s.grant(r.Kube.Permission, duration, "", r.ID, &r)
}

func (s Session) Grant(name string, duration time.Duration, plane string) error {
	var nonce [12]byte
	rand.Read(nonce[:])
	prefix := "mac"
	if s.CA.File() {
		prefix = "file"
	}
	id := fmt.Sprintf("%s-%s-%x", prefix, time.Now().Format("20060102"), nonce)
	_, err := s.grant(name, duration, plane, id, nil)
	return err
}

func (s Session) grant(name string, duration time.Duration, plane, id string, r *access.Request) (access.Response, error) {
	var reply access.Response
	p, err := s.permission(name)
	if err != nil {
		return reply, err
	}
	if duration < 10*time.Minute || duration > 8*time.Hour || duration%time.Second != 0 {
		return reply, errors.New("時間は 10〜480 分、秒単位で指定してください")
	}
	i := slices.IndexFunc(s.Planes, func(t config.Target) bool { return plane == "" || plane == t.Name })
	if i < 0 {
		return reply, errors.New("発行先の control plane が設定にありません")
	}
	target := s.Planes[i]
	marks, err := s.show()
	if err != nil {
		return reply, err
	}
	for _, m := range marks {
		if m.matches(p) || m.ID == id {
			return reply, fmt.Errorf("閉じていない印があります。先に revoke: %s 期限 %s", m.ID, m.Expires.Local().Format(time.RFC3339))
		}
	}
	if !s.patch(target, p, nil, true) {
		return reply, errors.New("届け先の Secret への書き込みを確認できません")
	}
	pub, key, err := disposable()
	if err != nil {
		return reply, err
	}
	now := time.Now()
	spec := cert.Spec{
		ID:         "kube/" + p.Agent + "/" + id,
		Principals: []string{"kube-issuer:" + s.Kube.Cluster},
		CA:         s.CA.PublicKey, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		From: now.Add(-5 * time.Minute), Before: now.Add(5 * time.Minute),
		Command: fmt.Sprintf("issue %s %s %d %s", p.Agent, name, duration/time.Second, id),
	}
	a := s.Agent
	pod := ""
	if a.Pod != "" {
		pod = "、Pod " + a.Pod
	}
	if _, err := fmt.Fprintf(s.Out, "%s %s → %s / %s (%s)\n%s\n"+
		"発行先 %s / %s、期間 %s（期限の目安 %s）\n"+
		"届け先 %s %s/Secret %s キー %s%s\n"+
		"署名: CA %s  %s %s %s（%s から %s）\n",
		id, p.Agent, s.Kube.Cluster, name, p.Context, p.Description,
		target.Name, target.Address, duration, now.Add(duration).Format(time.RFC3339),
		s.destination(target), a.Namespace, p.Secret, name, pod,
		s.CA.Label, spec.Principals[0], spec.Command, ssh.FingerprintSHA256(pub), spec.From.Format(time.RFC3339), spec.Before.Format(time.RFC3339)); err != nil {
		return reply, err
	}
	if r != nil {
		if _, err := fmt.Fprintf(s.Out, "\n申請 ID %s\n%s", r.ID, r.Explanation(int(duration/time.Minute))); err != nil {
			return reply, err
		}
	}
	for _, m := range marks {
		if m.Permission != name {
			continue
		}
		expires := m.Expires.Local().Format(time.RFC3339)
		warning := fmt.Sprintf("同じ権限 %s が、いま %s にも渡っています（期限 %s）。", name, m.Agent, expires)
		action := "交代なら、先に閉じてください"
		if !m.Expires.After(now) {
			warning = fmt.Sprintf("%s の同じ権限 %s は期限切れですが、印を閉じていません（期限 %s）。", m.Agent, name, expires)
			action = "印を閉じてください"
		}
		if _, err := fmt.Fprintf(s.Out, "\n注意: %s\n%s: penelope-grant revoke --kube %s --to %s\n\n", warning, action, name, m.Agent); err != nil {
			return reply, err
		}
	}
	if s.Store != "" {
		if err := s.Store.ShowOpen(s.Out, ""); err != nil {
			return reply, err
		}
	}
	if _, err := fmt.Fprintf(s.Out, "許す場合だけ権限名 %s を入力: ", name); err != nil {
		return reply, err
	}
	answer, err := bufio.NewReader(s.In).ReadString('\n')
	if err != nil || strings.TrimSpace(answer) != name {
		return reply, errors.New("発行を中止しました")
	}
	if s.Unlock != nil {
		if err := s.Unlock(); err != nil {
			return reply, err
		}
	}
	if err := s.Check(); err != nil {
		return reply, err
	}
	if !time.Now().Before(spec.Before) || r != nil && !time.Now().Before(r.Expires) {
		return reply, errors.New("確認中に期限を過ぎました")
	}
	line, err := s.Sign(spec)
	if err != nil {
		return reply, err
	}
	if err := spec.Verify(line); err != nil {
		return reply, err
	}
	if r != nil && !time.Now().Before(r.Expires) {
		return reply, errors.New("署名中に申請期限を過ぎました")
	}
	body, code := s.plane(target, "", nil, key, line)
	// Exit 3 is a definitive conflict. Closing would destroy someone else's grant.
	if code == 3 {
		return reply, errors.New("別の発行の印があります。list で確認してください")
	}
	var result issued
	if code != 0 || json.Unmarshal(body, &result, json.RejectUnknownMembers(true)) != nil ||
		!tokenPattern.MatchString(result.Token) || result.TokenID == "" ||
		!result.Expires.After(time.Now()) || result.Expires.After(time.Now().Add(duration+5*time.Minute)) {
		return reply, errors.Join(errors.New("発行結果を確認できません。再発行せず閉鎖を試みました"), s.close(p))
	}
	if !s.patch(target, p, []byte(result.Token), false) {
		return reply, errors.Join(errors.New("書き込み結果を確認できません。閉鎖を試みました"), s.close(p))
	}
	s.notify(target)
	marks, err = s.show()
	if err != nil {
		return reply, errors.Join(err, errors.New("渡ったものとして revoke してください"))
	}
	for _, m := range marks {
		if m.matches(p) && m.ID == id {
			_, err := fmt.Fprintf(s.Out, "渡した: %s %s %s 期限 %s context %s\n", id, p.Agent, name, result.Expires.Local().Format(time.RFC3339), p.Context)
			if r != nil {
				reply = access.Response{Version: 1, ID: id, Kind: "kube", Decision: "granted", Before: result.Expires.UTC(),
					Kube: &access.KubeGrant{Permission: p.Name, Context: p.Context}}
			}
			return reply, err
		}
	}
	return reply, errors.New("渡している間に閉じられた。list で確認してください")
}
