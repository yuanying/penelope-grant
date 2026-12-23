// Package config owns the private allowlist. Never derive connection details from a request.
package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
)

type Config struct {
	CAs    []CA    `json:"cas"`
	Agents []Agent `json:"agents"`
}
type CA struct {
	Label     string `json:"label"`
	PublicKey string `json:"public_key"`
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

func (c Config) Validate() error {
	if len(c.CAs) == 0 || len(c.Agents) == 0 {
		return errors.New("cas と agents は必須です")
	}
	labels, keys := map[string]bool{}, map[string]bool{}
	for i, ca := range c.CAs {
		if _, err := Key(ca.PublicKey, ssh.KeyAlgoSKECDSA256); err != nil || !name.MatchString(ca.Label) || labels[ca.Label] || keys[ca.PublicKey] {
			return fmt.Errorf("cas[%d]: ラベルか公開鍵が不正または重複", i)
		}
		labels[ca.Label], keys[ca.PublicKey] = true, true
	}
	names, users := map[string]bool{}, map[string]bool{}
	for i, a := range c.Agents {
		if !name.MatchString(a.Name) || names[a.Name] || !user.MatchString(a.User) || users[a.User] || slices.Contains([]string{"root", "ubuntu", "yuanying"}, a.User) {
			return fmt.Errorf("agents[%d]: 住人名か専用ユーザーが不正または重複", i)
		}
		names[a.Name], users[a.User] = true, true
		login, addr, _ := strings.Cut(a.Destination, "@")
		if !user.MatchString(login) || !ip(addr) || !name.MatchString(a.Namespace) || !name.MatchString(a.Pod) || !slices.Contains(a.Kubectl, "kubectl") || !slices.Equal(a.Kinds, []string{"ssh"}) || len(a.Targets) == 0 {
			return fmt.Errorf("agents[%d]: 取り寄せ先・種類・対象を確認してください", i)
		}
		for _, word := range a.Kubectl {
			if !argument.MatchString(word) {
				return errors.New("kubectl の引数が不正です")
			}
		}
		if slices.ContainsFunc(c.Agents, func(other Agent) bool { return other.User == login }) {
			return errors.New("申請先の管理ユーザーと専用ユーザーは分けてください")
		}
		for _, t := range a.Targets {
			if !user.MatchString(t.Admin) || slices.ContainsFunc(c.Agents, func(other Agent) bool { return other.User == t.Admin }) {
				return errors.New("対象の admin が不正または専用ユーザーと同じです")
			}
		}
		if err := validateTargets(a.Targets); err != nil {
			return fmt.Errorf("agents[%d]: %w", i, err)
		}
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

func (c Config) Select(agent string) (Agent, error) {
	for _, a := range c.Agents {
		if a.Name == agent || agent == "" && len(c.Agents) == 1 {
			return a, nil
		}
	}
	return Agent{}, errors.New("--agent で登録済みの住人を指定してください")
}
