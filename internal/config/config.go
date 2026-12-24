// Package config owns the private allowlist. Never derive connection details from a request.
package config

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

const IssuerUser = "penelope-issuer"

type Kube struct {
	Cluster      string       `json:"cluster"`
	ControlPlane []string     `json:"control_plane"`
	Namespace    string       `json:"namespace"`
	Server       string       `json:"server"`
	Port         uint16       `json:"port"`
	Permissions  []Permission `json:"permissions"`
}

type Permission struct {
	Agent       string `json:"agent"`
	Name        string `json:"name"`
	Secret      string `json:"secret"`
	Context     string `json:"context"`
	Description string `json:"description"`
	AfterClose  string `json:"after_close"`
}

type Config struct {
	Kube   *Kube   `json:"kube,omitempty"`
	CAs    []CA    `json:"cas"`
	Agents []Agent `json:"agents"`
}
type CA struct {
	Label     string `json:"label"`
	PublicKey string `json:"public_key"`
	Expires   Date   `json:"expires,omitempty"`
}

// Distinguish an omitted expiry from an explicit empty string or null.
type Date string

func (d *Date) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	if _, err := time.Parse(time.DateOnly, value); err != nil {
		return err
	}
	*d = Date(value)
	return nil
}

// Until is exclusive: the entire configured UTC date is usable.
func (ca CA) Until() time.Time {
	day, err := time.Parse(time.DateOnly, string(ca.Expires))
	if err != nil {
		return time.Time{}
	}
	return day.AddDate(0, 0, 1)
}

// PublicKey has already passed the canonical encoding check in Validate.
func (ca CA) File() bool { return strings.HasPrefix(ca.PublicKey, ssh.KeyAlgoED25519+" ") }

func CheckRequestKey(cas []CA, key string) error {
	for _, ca := range cas {
		if ca.PublicKey == key {
			return errors.New("申請の鍵が CA と同じです")
		}
	}
	return nil
}

type Agent struct {
	Name        string   `json:"name"`
	User        string   `json:"user"`
	Destination string   `json:"destination"`
	Kubectl     []string `json:"kubectl"`
	Namespace   string   `json:"namespace"`
	Pod         string   `json:"pod"`
	Kinds       []string `json:"kinds"`
	Targets     []Target `json:"targets"`
}
type Target struct {
	Name     string   `json:"name"`
	Address  string   `json:"address"`
	Admin    string   `json:"admin"`
	Port     uint16   `json:"port"`
	HostKeys []string `json:"host_keys"`
	Group    string   `json:"group"`
	Source   string   `json:"source"`
	Warning  string   `json:"warning"`
	Rules    []string `json:"rules"`
}

// Empty and null SSH fields must not look like omitted fields.
func (a *Agent) UnmarshalJSON(data []byte) error {
	type plain Agent
	if err := json.Unmarshal(data, (*plain)(a), json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	if len(a.Kinds) == 0 {
		var fields struct {
			User    jsontext.Value `json:"user"`
			Targets jsontext.Value `json:"targets"`
		}
		if err := json.Unmarshal(data, &fields); err != nil {
			return err
		}
		if fields.User != nil || fields.Targets != nil {
			return errors.New("kube 専用の住人には user・targets を書けません")
		}
	}
	return nil
}

func Decode(data []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(data, &c, json.RejectUnknownMembers(true)); err != nil {
		return Config{}, fmt.Errorf("設定の JSON: %w", err)
	}
	return c, c.Validate()
}

// Key accepts just one canonical, bare public key. ParseAuthorizedKey alone
// also accepts options, comments, multiple lines and mismatched type names.
func Key(line string, kinds ...string) (ssh.PublicKey, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || !slices.Contains(kinds, k.Type()) || string(ssh.MarshalAuthorizedKey(k)) != line+"\n" {
		return nil, errors.New("公開鍵の形式または種類が違います")
	}
	return k, nil
}

var (
	name = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	user = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	// ssh joins remote arguments with spaces and invokes a shell.
	argument = regexp.MustCompile(`^[a-zA-Z0-9_./=:-]+$`)
)

func ip(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == "" && a.String() == s && !a.Is4In6() && !a.IsUnspecified() && !a.IsMulticast()
}
func line(s string) bool {
	return strings.TrimSpace(s) != "" && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) == -1
}

func ValidName(s string) bool { return name.MatchString(s) }

func (a Agent) SSH() bool { return slices.Equal(a.Kinds, []string{"ssh"}) }

func (c Config) Validate() error {
	if len(c.CAs) == 0 || len(c.Agents) == 0 {
		return errors.New("cas と agents は必須です")
	}
	labels, keys := map[string]bool{}, map[string]bool{}
	for i, ca := range c.CAs {
		if _, err := Key(ca.PublicKey, ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoED25519); err != nil || !name.MatchString(ca.Label) || labels[ca.Label] || keys[ca.PublicKey] {
			return fmt.Errorf("cas[%d]: ラベルか公開鍵が不正または重複", i)
		}
		if ca.File() && ca.Until().IsZero() || !ca.File() && ca.Expires != "" {
			return fmt.Errorf("cas[%d]: expires (YYYY-MM-DD) はファイルの CA にだけ必須です", i)
		}
		labels[ca.Label], keys[ca.PublicKey] = true, true
	}
	names, users := map[string]bool{}, map[string]bool{}
	for i, a := range c.Agents {
		if a.Name == "kube-issuer" || a.Name == IssuerUser || !name.MatchString(a.Name) || names[a.Name] {
			return fmt.Errorf("agents[%d]: 住人名か専用ユーザーが不正または重複", i)
		}
		names[a.Name] = true
		if a.SSH() {
			if !user.MatchString(a.User) || users[a.User] || slices.Contains([]string{"root", "ubuntu", "yuanying", IssuerUser}, a.User) || len(a.Targets) == 0 || a.Pod == "" || a.Destination == "" {
				return fmt.Errorf("agents[%d]: ssh の専用ユーザー・対象・申請先を確認してください", i)
			}
			users[a.User] = true
		} else if len(a.Kinds) != 0 || a.User != "" || a.Targets != nil || c.Kube == nil || !slices.ContainsFunc(c.Kube.Permissions, func(p Permission) bool { return p.Agent == a.Name }) {
			return fmt.Errorf("agents[%d]: kube 専用なら user・targets を省き、権限を設定してください", i)
		}
		login, addr, _ := strings.Cut(a.Destination, "@")
		if a.Destination != "" && (login == IssuerUser || !user.MatchString(login) || !ip(addr)) ||
			!name.MatchString(a.Namespace) || a.Pod != "" && !name.MatchString(a.Pod) ||
			!slices.Contains(a.Kubectl, "kubectl") && !slices.Contains(a.Kubectl, "/opt/bin/kubectl") {
			return fmt.Errorf("agents[%d]: 取り寄せ先・種類・対象を確認してください", i)
		}
		for _, word := range a.Kubectl {
			if !argument.MatchString(word) {
				return errors.New("kubectl の引数が不正です")
			}
		}
		if login != "" && slices.ContainsFunc(c.Agents, func(other Agent) bool { return other.User == login }) {
			return errors.New("申請先の管理ユーザーと専用ユーザーは分けてください")
		}
		for _, t := range a.Targets {
			if t.Admin == IssuerUser || !user.MatchString(t.Admin) || slices.ContainsFunc(c.Agents, func(other Agent) bool { return other.User == t.Admin }) {
				return errors.New("対象の admin が不正または専用ユーザーと同じです")
			}
		}
		if err := validateTargets(a.Targets); err != nil {
			return fmt.Errorf("agents[%d]: %w", i, err)
		}
	}
	if c.Kube != nil {
		return c.Kube.validate(c.Agents, names)
	}
	return nil
}

// Reuse reviewed SSH routes. A control plane name must mean the same
// endpoint for every resident, including during emergency revocation.
func (k Kube) validate(agents []Agent, names map[string]bool) error {
	if !ValidName(k.Cluster) || !ValidName(k.Namespace) || !ip(k.Server) || k.Port == 0 || len(k.ControlPlane) == 0 || len(k.Permissions) == 0 {
		return errors.New("kube: クラスタ・API・対象・権限を確認してください")
	}
	for i, n := range k.ControlPlane {
		var route Target
		for _, a := range agents {
			for _, t := range a.Targets {
				if t.Name != n {
					continue
				}
				if route.Name != "" && (route.Address != t.Address || route.Port != t.Port || route.Admin != t.Admin || !slices.Equal(route.HostKeys, t.HostKeys)) {
					return fmt.Errorf("kube: control plane の接続先が一致しません: %q", n)
				}
				route = t
			}
		}
		if route.Name == "" || slices.Contains(k.ControlPlane[:i], n) {
			return fmt.Errorf("kube: control plane が未登録または重複: %q", n)
		}
	}
	seen := map[string]bool{}
	for i, p := range k.Permissions {
		sa := p.Agent + "-" + p.Name
		if !names[p.Agent] || !ValidName(p.Name) || len(p.Name) > 40 || seen[sa] || sa == "issuer-token" || !ValidName(p.Secret) || !ValidName(p.Context) || !line(p.Description) || !line(p.AfterClose) {
			return fmt.Errorf("kube.permissions[%d]: 権限が不正または身元が重複", i)
		}
		seen[sa] = true
	}
	return nil
}

func validateTargets(targets []Target) error {
	names, addresses := map[string]bool{}, map[string]bool{}
	sources := map[string]string{}
	for i, t := range targets {
		if !name.MatchString(t.Name) || names[t.Name] || !ip(t.Address) || addresses[t.Address] || t.Port == 0 || !name.MatchString(t.Group) || !line(t.Warning) || len(t.Rules) == 0 || len(t.HostKeys) == 0 {
			return fmt.Errorf("targets[%d]: 対象の設定が不正または重複", i)
		}
		names[t.Name], addresses[t.Address] = true, true
		prefix, err := netip.ParsePrefix(t.Source)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() || prefix.Masked().String() != t.Source {
			return fmt.Errorf("targets[%d]: 送り元が不正", i)
		}
		if t.Group != "single" {
			if prev := sources[t.Group]; prev != "" && prev != t.Source {
				return errors.New("同じ組の送り元が異なります")
			}
			sources[t.Group] = t.Source
		}
		for _, r := range t.Rules {
			if !line(r) {
				return errors.New("rules には空でない一行の文を指定してください")
			}
		}
		for j, k := range t.HostKeys {
			if _, err := Key(k, ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA); err != nil || slices.Contains(t.HostKeys[:j], k) {
				return fmt.Errorf("targets[%d]: ホスト鍵が不正または重複", i)
			}
		}
	}
	return nil
}

// ControlPlanes follows the configured order, independent of --agent.
func (c Config) ControlPlanes() []Target {
	var routes []Target
	if c.Kube != nil {
		for _, n := range c.Kube.ControlPlane {
			for _, a := range c.Agents {
				if i := slices.IndexFunc(a.Targets, func(t Target) bool { return t.Name == n }); i >= 0 {
					routes = append(routes, a.Targets[i])
					break
				}
			}
		}
	}
	return routes
}

func (c Config) Select(agent string) (Agent, error) {
	for _, a := range c.Agents {
		if a.Name == agent || agent == "" && len(c.Agents) == 1 {
			return a, nil
		}
	}
	return Agent{}, errors.New("--agent で登録済みの住人を指定してください")
}
