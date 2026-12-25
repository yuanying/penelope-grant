// Package access defines the version 1 penelope-access protocol.
package access

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/yuanying/penelope-grant/internal/config"
	"golang.org/x/crypto/ssh"
)

type Request struct {
	RequestFields
	SSH  SSHRequest  `json:"ssh,omitzero"`
	Kube KubeRequest `json:"kube,omitzero"`
}

type RequestFields struct {
	Version  int            `json:"version"`
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Agent    string         `json:"agent"`
	Status   string         `json:"status"`
	Created  time.Time      `json:"created_at"`
	Expires  time.Time      `json:"expires_at"`
	Minutes  int            `json:"duration_minutes"`
	Reason   string         `json:"reason"`
	Plan     jsontext.Value `json:"plan"`
	Review   string         `json:"review"`
	Response jsontext.Value `json:"response,omitzero"`
}

type KubeRequest struct {
	Permission string `json:"permission"`
}

func (r *Request) UnmarshalJSON(data []byte) error {
	var wire struct {
		RequestFields
		Details map[string]jsontext.Value `json:",embed"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*r = Request{RequestFields: wire.RequestFields}
	payload := wire.Details[r.Kind]
	if len(wire.Details) != 1 || payload.Kind() != '{' {
		return errInvalid
	}
	switch r.Kind {
	case "ssh":
		return json.Unmarshal(payload, &r.SSH, json.RejectUnknownMembers(true))
	case "kube":
		return json.Unmarshal(payload, &r.Kube, json.RejectUnknownMembers(true))
	default:
		return nil
	}
}

type SSHRequest struct {
	Targets   []string `json:"targets"`
	PublicKey string   `json:"public_key"`
}

type Response struct {
	Version  int        `json:"version"`
	ID       string     `json:"id"`
	Kind     string     `json:"kind"`
	Decision string     `json:"decision"`
	Reason   string     `json:"reason,omitempty"`
	Before   time.Time  `json:"valid_before,omitzero"`
	Rules    []string   `json:"rules,omitempty"`
	SSH      *SSHGrant  `json:"ssh,omitempty"`
	Kube     *KubeGrant `json:"kube,omitempty"`
}

type KubeGrant struct {
	Permission string `json:"permission"`
	Context    string `json:"context"`
}

type SSHGrant struct {
	Certificate string `json:"certificate"`
	Hosts       []Host `json:"hosts"`
}
type Host struct {
	Name     string   `json:"name"`
	Address  string   `json:"address"`
	Port     uint16   `json:"port"`
	User     string   `json:"user"`
	HostKeys []string `json:"host_keys"`
}

var (
	idPattern         = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	targetPattern     = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	permissionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	errInvalid        = errors.New("申請の形式・住人・種類が不正です")
)

func ValidID(id string) bool { return idPattern.MatchString(id) }

func DirectKubeID(id string) bool {
	return strings.HasPrefix(id, "mac-") || strings.HasPrefix(id, "file-")
}

func jsTrimSpace(r rune) bool {
	return r == '\ufeff' || r != '\u0085' && unicode.IsSpace(r)
}

func (r Request) validate(a config.Agent) error {
	if r.Version != 1 || !a.SSH() || r.Kind == "" || r.Agent != a.Name || !ValidID(r.ID) ||
		!slices.Contains([]string{"pending", "denied", "granted", "withdrawn", "expired"}, r.Status) ||
		r.Created.IsZero() || r.Expires.Sub(r.Created) != 24*time.Hour || r.Minutes < 10 || r.Minutes > 480 ||
		strings.TrimFunc(r.Reason, jsTrimSpace) == "" || strings.ContainsRune(r.Reason, 0) || utf8.RuneCountInString(r.Reason) > 2000 || r.Review != "done" && r.Review != "none" {
		return errInvalid
	}
	if string(r.Plan) != "null" {
		var plan string
		if json.Unmarshal(r.Plan, &plan) != nil {
			return errInvalid
		}
		u, err := url.Parse(plan)
		if err != nil || u.Hostname() == "" || u.Scheme != "https" || utf8.RuneCountInString(plan) > 500 {
			return errInvalid
		}
	}
	if r.Status == "pending" && len(r.Response) > 0 && string(r.Response) != "null" {
		return errInvalid
	}
	if r.Kind == "kube" && !permissionPattern.MatchString(r.Kube.Permission) {
		return errInvalid
	}
	if r.Kind != "ssh" {
		return nil
	}
	if len(r.SSH.Targets) < 1 || len(r.SSH.Targets) > 8 {
		return errInvalid
	}
	for i, t := range r.SSH.Targets {
		if !targetPattern.MatchString(t) || slices.Contains(r.SSH.Targets[:i], t) {
			return errInvalid
		}
	}
	_, err := config.Key(r.SSH.PublicKey, ssh.KeyAlgoED25519)
	return err
}

// Show also accepts historical requests for revocation.
func Show(data []byte, a config.Agent, id string) (Request, error) {
	var r Request
	if json.Unmarshal(data, &r, json.RejectUnknownMembers(true)) != nil || r.ID != id || r.Kind != "ssh" && r.Kind != "kube" {
		return r, errInvalid
	}
	if err := r.validate(a); err != nil {
		return r, err
	}
	return r, nil
}

func Pending(data []byte, a config.Agent, id string, now time.Time) (Request, error) {
	if DirectKubeID(id) {
		return Request{}, errors.New("申請なしで渡す kube 用の ID です")
	}
	r, err := Show(data, a, id)
	if err != nil {
		return r, err
	}
	if r.Status != "pending" || now.Before(r.Created) || !now.Before(r.Expires) {
		return r, errors.New("申請が保留中でないか有効期間外です")
	}
	return r, nil
}

func List(data []byte, a config.Agent) ([]Request, error) {
	var l struct {
		Version  int       `json:"version"`
		Requests []Request `json:"requests"`
	}
	if json.Unmarshal(data, &l, json.RejectUnknownMembers(true)) != nil || l.Version != 1 || l.Requests == nil || len(l.Requests) > 25 {
		return nil, errInvalid
	}
	seen := map[string]bool{}
	for _, r := range l.Requests {
		if err := r.validate(a); err != nil {
			return nil, err
		}
		if seen[r.ID] {
			return nil, errInvalid
		}
		seen[r.ID] = true
	}
	return l.Requests, nil
}

// Only a successful respond returning this same request in the expected
// state confirms delivery. A later show cannot establish who answered.
func Confirmed(data []byte, r Request, want Response) bool {
	var got Request
	if json.Unmarshal(data, &got, json.RejectUnknownMembers(true)) != nil {
		return false
	}
	if r.Kind == "kube" || len(got.Response) > 0 && string(got.Response) != "null" {
		var reply Response
		if json.Unmarshal(got.Response, &reply, json.RejectUnknownMembers(true)) != nil || !reflect.DeepEqual(reply, want) {
			return false
		}
	}
	r.Status = want.Decision
	got.Response, r.Response = nil, nil
	return reflect.DeepEqual(got, r)
}

func (r Request) Explanation(grantedMinutes int) string {
	review := "未"
	if r.Review == "done" {
		review = "済み"
	}
	return fmt.Sprintf("  申請 %d 分 → 許可 %d 分\n\n%s の説明（未確認）\n  理由 %q\n  計画 %q  レビュー %s（自己申告）\n",
		r.Minutes, grantedMinutes, r.Agent, r.Reason, r.planText(), review)
}

func (r Request) planText() string {
	if bytes.Equal(r.Plan, []byte("null")) {
		return "なし"
	}
	var plan string
	if err := json.Unmarshal(r.Plan, &plan); err != nil {
		return "不正"
	}
	return plan
}
