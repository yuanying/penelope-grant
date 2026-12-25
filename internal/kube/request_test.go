package kube

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/cert"
	"github.com/yuanying/penelope-grant/internal/grant"
	"github.com/yuanying/penelope-grant/internal/receipt"
	"golang.org/x/crypto/ssh"
)

func pendingRepair() access.Request {
	start := time.Now().UTC().Add(-time.Hour)
	return access.Request{RequestFields: access.RequestFields{
		Version: 1, Agent: "iris", ID: "req-8", Kind: "kube", Status: "pending",
		Created: start, Expires: start.Add(24 * time.Hour), Minutes: 180,
		Reason: "repair\nnow", Plan: []byte(`"https://example.org/plan"`), Review: "done",
	}, Kube: access.KubeRequest{Permission: "repair"}}
}

func TestKubeRequestRejectsOutOfScopeBeforeSigning(t *testing.T) {
	for _, tc := range []struct {
		name    string
		minutes int
		holder  string
	}{
		{"longer than request", 181, "iris"},
		{"another resident's permission", 30, "jade"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := example()
			s.Agent.Kinds = []string{"ssh"}
			s.Kube.Permissions[0].Agent = tc.holder
			s.run = func(time.Duration, []string, []byte) ([]byte, int) { return []byte("[]"), 0 }
			s.Sign = func(cert.Spec) (string, error) { t.Fatal("signed outside request or config"); return "", nil }
			g := grant.Session{Agent: s.Agent, GrantKube: s.GrantRequest}
			g.Call = func(string, string, []byte) ([]byte, error) { return json.Marshal(pendingRepair()) }
			if g.Grant("req-8", tc.minutes) == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestKubeCannotReuseSSHReceiptID(t *testing.T) {
	s := example()
	s.Store = receipt.Store(t.TempDir() + "/receipts")
	if err := s.Store.Save(receipt.Record{Agent: "iris", ID: "req-8", State: "delivered"}, true); err != nil {
		t.Fatal(err)
	}
	s.run = func(time.Duration, []string, []byte) ([]byte, int) { return []byte("[]"), 0 }
	s.Sign = func(cert.Spec) (string, error) { t.Fatal("signed with ambiguous ID"); return "", nil }
	if _, err := s.GrantRequest(pendingRepair(), time.Hour); err == nil {
		t.Fatal("ambiguous ID")
	}
}

func TestKubeConfirmationComparesRequestedAndShortenedDuration(t *testing.T) {
	s := example()
	s.run = func(time.Duration, []string, []byte) ([]byte, int) { return []byte("[]"), 0 }
	s.In = strings.NewReader("\n")
	_, _ = s.GrantRequest(pendingRepair(), 30*time.Minute)
	if !strings.Contains(fmt.Sprint(s.Out), "申請 180 分 → 許可 30 分") {
		t.Fatal(s.Out)
	}
}

func TestKubeAnswersOnlyAfterVerifiedDelivery(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		minutes                 int
		wantCommand, wantEvents string
	}{
		{"requested duration", 0, "issue iris repair 10800 req-8", "issue write verify respond"},
		{"marker replaced", 30, "issue iris repair 1800 req-8", "issue write verify"},
		{"lost reply", 30, "issue iris repair 1800 req-8", "issue write verify respond respond"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := example()
			s.Agent.Kinds = []string{"ssh"}
			s.Kube.Permissions[0].Context = "demo-repair"
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			ca, err := ssh.NewSignerFromKey(key)
			if err != nil {
				t.Fatal(err)
			}
			s.CA.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey())))
			s.Sign = func(p cert.Spec) (string, error) {
				if p.Command != tc.wantCommand || p.ID != "kube/iris/req-8" {
					t.Fatal(p.Command, p.ID)
				}
				for _, text := range []string{"未確認", `"repair\nnow"`, "https://example.org/plan", "レビュー 済み", "権限名 repair"} {
					if !strings.Contains(fmt.Sprint(s.Out), text) {
						t.Fatal(s.Out)
					}
				}
				return signIssue(t, ca, p)
			}
			var events []string
			expires := time.Now().UTC().Add(29 * time.Minute).Format(time.RFC3339)
			s.run = func(_ time.Duration, args []string, _ []byte) ([]byte, int) {
				cmd := strings.Join(args, " ")
				switch {
				case strings.HasSuffix(cmd, " show"):
					if len(events) == 0 {
						return []byte("[]"), 0
					}
					events = append(events, "verify")
					id := "req-8"
					if tc.name == "marker replaced" {
						id = "other"
					}
					return []byte("[" + strings.Replace(marker, "mac-20260101-abcd", id, 1) + "]"), 0
				case strings.HasSuffix(cmd, " false"):
					events = append(events, "issue")
					return fmt.Appendf(nil, `{"token":"fake.payload.signature","expires":%q,"token_id":"abc"}`, expires), 0
				case strings.Contains(cmd, "--dry-run"), strings.Contains(cmd, "annotate pod"):
				case strings.Contains(cmd, "patch secret"):
					events = append(events, "write")
				default:
					t.Fatal(cmd)
				}
				return nil, 0
			}
			r := pendingRepair()
			g := grant.Session{Agent: s.Agent, GrantKube: s.GrantRequest}
			var first []byte
			g.Call = func(op, id string, body []byte) ([]byte, error) {
				if op == "show" {
					return json.Marshal(r)
				}
				events = append(events, op)
				want := map[string]any{
					"version": float64(1), "id": "req-8", "kind": "kube", "decision": "granted", "valid_before": expires,
					"kube": map[string]any{"permission": "repair", "context": "demo-repair"},
				}
				var reply map[string]any
				if id != r.ID || json.Unmarshal(body, &reply) != nil || !reflect.DeepEqual(reply, want) {
					t.Fatal("expected only the grant envelope, permission and context")
				}
				if tc.name == "lost reply" {
					if first != nil && !bytes.Equal(first, body) {
						t.Fatal("response changed on retry")
					}
					first = bytes.Clone(body)
					return nil, errors.New("offline")
				}
				r.Response, r.Status = body, "granted"
				return json.Marshal(r)
			}
			err = g.Grant(r.ID, tc.minutes)
			if strings.Join(events, " ") != tc.wantEvents || (err == nil) != (tc.name == "requested duration") || strings.Contains(fmt.Sprint(s.Out), "渡した") != (tc.name != "marker replaced") {
				t.Fatal(events, err, s.Out)
			}
		})
	}
}
