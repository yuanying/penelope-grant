package kube

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuanying/penelope-grant/internal/cert"
	"github.com/yuanying/penelope-grant/internal/config"
	"github.com/yuanying/penelope-grant/internal/receipt"
	"golang.org/x/crypto/ssh"
)

const marker = `{"agent":"iris","permission":"repair","id":"mac-20260101-abcd","expires":"2026-01-01T00:00:00Z"}`

func example() Session {
	return Session{
		Agent:  config.Agent{Name: "iris", Destination: "admin@192.0.2.1", Namespace: "lab", Pod: "helper-0", Kubectl: []string{"kubectl"}},
		Kube:   &config.Kube{Cluster: "demo", Permissions: []config.Permission{{Agent: "iris", Name: "repair", Secret: "windows", AfterClose: "check settings"}}},
		Planes: []config.Target{{Name: "alpha", Address: "192.0.2.2"}, {Name: "beta", Address: "192.0.2.3"}},
		Out:    new(bytes.Buffer), In: strings.NewReader("repair\n"), Check: func() error { return nil },
	}
}

func TestKubeConfirmationIncludesBothResidentsSSHGrants(t *testing.T) {
	s := example()
	s.Store = receipt.Store(t.TempDir() + "/receipts")
	for _, agent := range []string{"iris", "jade"} {
		if err := s.Store.Save(receipt.Record{Agent: agent, ID: "older", State: "delivered"}, true); err != nil {
			t.Fatal(err)
		}
	}
	s.In = strings.NewReader("\n")
	s.run = func(time.Duration, []string, []byte) ([]byte, int) { return []byte("[]"), 0 }
	_ = s.Grant("repair", time.Hour, "")
	view := fmt.Sprint(s.Out)
	if !strings.Contains(view, "iris revoke older") || !strings.Contains(view, "jade revoke older\n許す場合") {
		t.Fatal(view)
	}
}

func TestExpiredMarkerWarnsWithoutClaimingActiveAccess(t *testing.T) {
	s := example()
	s.In = strings.NewReader("\n")
	s.run = func(_ time.Duration, args []string, _ []byte) ([]byte, int) {
		if strings.HasSuffix(strings.Join(args, " "), " show") {
			return []byte("[" + strings.Replace(marker, "iris", "jade", 1) + "]"), 0
		}
		return nil, 0
	}
	_ = s.Grant("repair", time.Hour, "")
	if !strings.Contains(fmt.Sprint(s.Out), "注意: jade の同じ権限 repair は期限切れですが、印を閉じていません") {
		t.Fatal("expected an expired, unclosed marker warning")
	}
}

func signIssue(t *testing.T, ca ssh.Signer, p cert.Spec) (string, error) {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(p.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	c := ssh.Certificate{Key: pub, CertType: ssh.UserCert, KeyId: p.ID, ValidPrincipals: p.Principals, ValidAfter: uint64(p.From.Unix()), ValidBefore: uint64(p.Before.Unix()), Permissions: ssh.Permissions{CriticalOptions: map[string]string{"force-command": p.Command}}}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(&c))), nil
}

func TestIssueOnceAndContainToken(t *testing.T) {
	for mode, want := range map[string]string{
		"ok":                     "show probe issue write notify show",
		"plane":                  "show probe issue write show",
		"plane denied":           "show probe",
		"probe failed":           "show probe",
		"locked":                 "show probe",
		"unknown":                "show probe issue close clean notify",
		"invalid token":          "show probe issue close clean notify",
		"patch failed":           "show probe issue write close clean notify",
		"race":                   "show probe issue",
		"changed command":        "show probe",
		"closed during delivery": "show probe issue write notify show",
	} {
		t.Run(mode, func(t *testing.T) {
			s := example()
			plane := ""
			if strings.HasPrefix(mode, "plane") {
				plane = "beta"
				s.Agent.Destination, s.Agent.Pod = "", ""
				s.Planes[1].Admin = "keeper"
			}
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			ca, err := ssh.NewSignerFromKey(key)
			if err != nil {
				t.Fatal(err)
			}
			s.CA = config.CA{Label: "demo", PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey())))}
			if mode == "locked" {
				s.Unlock = func() error { return fmt.Errorf("locked") }
			}
			expires := time.Now().Add(30 * time.Minute).Format(time.RFC3339)
			var id string
			s.Sign = func(p cert.Spec) (string, error) {
				if mode == "plane denied" {
					t.Fatal("signed without write access")
				}
				if mode == "plane" {
					view := fmt.Sprint(s.Out)
					// Warn about the other holder immediately above the prompt, without blocking issuance.
					warning := "\n\n注意: 同じ権限 repair が、いま jade にも渡っています（期限 " + expires + "）。\n" +
						"交代なら、先に閉じてください: penelope-grant revoke --kube repair --to jade\n\n" +
						"許す場合だけ権限名 repair を入力: "
					if !strings.HasSuffix(view, warning) || strings.Count(view, expires) != 1 {
						t.Fatal("expected a single warning immediately before the prompt")
					}
					for _, word := range []string{"CA demo", "届け先 beta"} {
						if !strings.Contains(view, word) {
							t.Fatalf("missing %s before signing", word)
						}
					}
				}
				id = strings.TrimPrefix(p.ID, "kube/iris/")
				if !strings.HasPrefix(id, "file-") || p.Command != "issue iris repair 3600 "+id || p.Principals[0] != "kube-issuer:demo" || p.Before.Sub(p.From) != 10*time.Minute {
					t.Fatal("wrong signing scope")
				}
				if mode == "changed command" {
					p.Command += "0"
				}
				return signIssue(t, ca, p)
			}
			const secret = "fake.payload.signature"
			encoded := base64.StdEncoding.EncodeToString([]byte(secret))
			var steps []string
			s.run = func(timeout time.Duration, args []string, in []byte) ([]byte, int) {
				cmd := strings.Join(args, " ")
				if strings.Contains(cmd, secret) || strings.Contains(cmd, encoded) {
					t.Fatal("token in argv")
				}
				if plane != "" && strings.Contains(cmd, "patch secret") && (!strings.Contains(cmd, "-l keeper 192.0.2.3 cat | kubectl") || !strings.Contains(cmd, "-oHostKeyAlias=target")) {
					t.Fatal("wrong delivery route")
				}
				switch {
				case strings.HasSuffix(cmd, " show"):
					if mode == "plane" && id == "" {
						steps = append(steps, "show")
						other := strings.NewReplacer("iris", "jade", "2026-01-01T00:00:00Z", expires).Replace(marker)
						return []byte("[" + other + "]"), 0
					}
					steps = append(steps, "show")
					if id == "" || mode == "closed during delivery" {
						return []byte("[]"), 0
					}
					return []byte("[" + strings.ReplaceAll(marker, "mac-20260101-abcd", id) + "]"), 0
				case strings.Contains(cmd, "--dry-run=server"):
					// Removing an absent key can succeed even for an immutable Secret.
					if !strings.Contains(string(in), `"repair":""`) {
						t.Fatal("probe did not attempt a write")
					}
					steps = append(steps, "probe")
					if mode == "probe failed" || mode == "plane denied" {
						return nil, 1
					}
				case plane == "" && strings.Contains(cmd, "penelope-issuer 192.0.2.2"), plane != "" && strings.Contains(cmd, "penelope-issuer 192.0.2.3"):
					steps = append(steps, "issue")
					if timeout != 25*time.Second {
						t.Fatal("unbounded issue")
					}
					if mode == "unknown" {
						return []byte(secret), 255
					}
					if mode == "race" {
						return nil, 3
					}
					token := secret
					if mode == "invalid token" {
						token += "\n"
					}
					return fmt.Appendf(nil, `{"token":%q,"expires":%q,"token_id":"abc"}`, token, time.Now().Add(time.Hour).UTC().Format(time.RFC3339)), 0
				case strings.Contains(cmd, " revoke iris repair"):
					steps = append(steps, "close")
					return []byte(`{"closed":true}`), 0
				case strings.Contains(cmd, "patch secret windows") && strings.Contains(cmd, "--patch-file=/dev/stdin"):
					if strings.Contains(string(in), encoded) {
						steps = append(steps, "write")
						if mode == "patch failed" {
							return []byte(secret), 1
						}
					} else if strings.Contains(string(in), `"repair":null`) {
						steps = append(steps, "clean")
					} else {
						t.Fatal("wrong patch")
					}
				case strings.Contains(cmd, "annotate pod helper-0"):
					steps = append(steps, "notify")
					return nil, 1
				default:
					t.Fatal("unexpected ssh operation")
				}
				return nil, 0
			}
			err = s.Grant("repair", time.Hour, plane)
			view := fmt.Sprint(s.Out, err)
			if strings.Contains(view, secret) || strings.Contains(view, encoded) {
				t.Fatal("token in output or error")
			}

			ok := mode == "ok" || mode == "plane"
			if mode == "plane" && !strings.Contains(view, "90 秒") {
				t.Fatal("no projection delay warning")
			}
			if strings.Join(steps, " ") != want || (err == nil) != ok || strings.Contains(view, "渡した") != ok {
				t.Fatalf("%v: %s", steps, view)
			}
		})
	}
}

func TestRevokeNeedsBothProofsAndStopsOnNewMarker(t *testing.T) {
	for _, tc := range []struct {
		body string
		code int
		want string
	}{{`{"closed":true}`, 1, "閉じられない"}, {`{"closed":false}`, 0, "閉じられない"}, {marker, 4, "mac-20260101-abcd"}, {`{"closed":true}`, 0, "掃除"}} {
		s := example()
		var attempts int
		s.run = func(_ time.Duration, args []string, _ []byte) ([]byte, int) {
			if strings.Contains(strings.Join(args, " "), " revoke ") {
				attempts++
				return []byte(tc.body), tc.code
			}
			return nil, 255
		}
		err := s.Revoke("repair")
		view := fmt.Sprint(s.Out, err)
		if !strings.Contains(view, tc.want) || (err == nil) != (tc.want == "掃除") || tc.code == 4 && attempts != 1 || err == nil && !strings.Contains(view, "check settings") {
			t.Errorf("%d: %s", attempts, view)
		}
	}
}
