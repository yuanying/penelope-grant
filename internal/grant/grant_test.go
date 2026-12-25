package grant_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/cert"
	"github.com/yuanying/penelope-grant/internal/config"
	"github.com/yuanying/penelope-grant/internal/grant"
	"github.com/yuanying/penelope-grant/internal/receipt"
	"golang.org/x/crypto/ssh"
)

func session(t *testing.T) (grant.Session, access.Request, *bytes.Buffer) {
	t.Helper()
	data, err := os.ReadFile("../../docs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile("../access/testdata/request.json")
	if err != nil {
		t.Fatal(err)
	}
	var r access.Request
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	r.Created = time.Now().UTC().Add(-time.Hour)
	r.Expires = r.Created.Add(24 * time.Hour)
	out := new(bytes.Buffer)
	s := grant.Session{Agent: cfg.Agents[0], CA: cfg.CAs[0], Store: receipt.Store(t.TempDir() + "/receipts"), In: strings.NewReader("req-7\n"), Out: out, Check: func() error { return nil }}
	return s, r, out
}

func TestRejectOutOfScopeWithoutSigning(t *testing.T) {
	for _, bad := range []string{"CA key", "unknown", "single", "other group", "longer", "dirty", "cancel"} {
		t.Run(bad, func(t *testing.T) {
			s, r, _ := session(t)
			minutes := 0
			switch bad {
			case "CA key":
				s.CAs = []config.CA{s.CA, {PublicKey: r.SSH.PublicKey}}
			case "unknown":
				r.SSH.Targets = []string{"unknown"}
			case "single", "other group":
				other := s.Agent.Targets[0]
				other.Name = "beta"
				other.Group = "other"
				if bad == "single" {
					other.Group = "single"
				}
				s.Agent.Targets = append(s.Agent.Targets, other)
				r.SSH.Targets = append(r.SSH.Targets, "beta")
			case "longer":
				minutes = 121
			case "dirty":
				s.Check = func() error { return errors.New("dirty") }
			case "cancel":
				s.In = strings.NewReader("no\n")
			}
			s.Call = func(op, id string, data []byte) ([]byte, error) { return json.Marshal(r) }
			s.Sign = func(cert.Spec) (string, error) { t.Fatal("unexpected signature"); return "", nil }
			if s.Grant(r.ID, minutes) == nil {
				t.Fatal("unexpected grant")
			}
		})
	}
}

func TestConfirmOnlyMatchingDeliveryAndNeverResign(t *testing.T) {
	for _, ack := range []bool{true, false} {
		s, r, out := session(t)
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ca, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		s.CA.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey())))
		s.Sign = func(p cert.Spec) (string, error) {
			saved, err := s.Store.Read(r.Agent, r.ID)
			if err != nil || saved.State != "uncertain" || saved.Spec.ID != "iris/req-7" || saved.Spec.PublicKey != r.SSH.PublicKey || saved.Spec.Before.Sub(saved.Spec.From) != 35*time.Minute {
				t.Fatalf("missing pre-sign receipt: %v", err)
			}
			key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(p.PublicKey))
			if err != nil {
				t.Fatal(err)
			}
			c := ssh.Certificate{CertType: ssh.UserCert, Key: key, KeyId: p.ID, ValidPrincipals: p.Principals, ValidAfter: uint64(p.From.Unix()), ValidBefore: uint64(p.Before.Unix()), Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": p.Source}, Extensions: map[string]string{"permit-pty": ""}}}
			if err := c.SignCert(rand.Reader, ca); err != nil {
				t.Fatal(err)
			}
			return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(&c))), nil
		}
		var first []byte
		s.Call = func(op, id string, body []byte) ([]byte, error) {
			if op == "show" {
				return json.Marshal(r)
			}
			if op == "list" {
				return nil, errors.New("offline")
			}
			if first == nil {
				first = bytes.Clone(body)
				return nil, errors.New("connection lost")
			}
			if !bytes.Equal(first, body) {
				t.Fatal("did not replay the same response")
			}
			var got access.Response
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatal(err)
			}
			saved, err := s.Store.Read(r.Agent, id)
			if err != nil || saved.Certificate == "" || got.SSH.Certificate != saved.Certificate || got.SSH.Hosts[0].Address != "192.0.2.2" || got.SSH.Hosts[0].User != "operator" {
				t.Fatal("wrong response or missing certificate")
			}
			updated := r
			updated.Status = "granted"
			if !ack {
				updated.ID = "different"
			}
			return json.Marshal(updated)
		}
		err = s.Grant(r.ID, 30)
		if (err == nil) != ack {
			t.Fatalf("ack=%v: %v", ack, err)
		}
		saved, err := s.Store.Read(r.Agent, r.ID)
		if err != nil || first == nil || (saved.State == "delivered") != ack {
			t.Fatalf("wrong receipt: %v", err)
		}
		if !ack {
			out.Reset()
			_ = s.List()
			if !strings.Contains(out.String(), "未確定") || !strings.Contains(out.String(), r.ID) {
				t.Fatal("lost uncertain grant while offline")
			}
		}
	}
}

func TestSSHConfirmationComparesRequestedAndShortenedDuration(t *testing.T) {
	s, r, out := session(t)
	s.Call = func(string, string, []byte) ([]byte, error) { return json.Marshal(r) }
	s.In = strings.NewReader("\n")
	_ = s.Grant(r.ID, 30)
	if !strings.Contains(out.String(), "申請 120 分 → 許可 30 分") {
		t.Fatal(out)
	}
}

func TestConfirmShowsOtherResidentAndUnknownMarkersWithoutBlocking(t *testing.T) {
	s, r, out := session(t)
	s.Agent.Targets[0].Source = config.Sources{"192.0.2.9/32", "192.0.2.3/32"}
	for _, a := range []string{"jade", "iris"} {
		if err := s.Store.Save(receipt.Record{Agent: a, ID: "older", State: "delivered"}, true); err != nil {
			t.Fatal(err)
		}
	}
	s.Call = func(string, string, []byte) ([]byte, error) { return json.Marshal(r) }
	s.ShowMarkers = func(io.Writer) error { return errors.New("offline") }
	stop := errors.New("stop")
	s.Sign = func(p cert.Spec) (string, error) {
		view := out.String()
		if p.Source != "192.0.2.9/32,192.0.2.3/32" || !strings.Contains(view, p.Source) || !strings.Contains(view, "jade revoke older") || strings.Contains(view, "iris revoke older") || !strings.Contains(view, "分からない\n署名する場合") {
			t.Fatal(view)
		}
		return "", stop
	}
	if !errors.Is(s.Grant(r.ID, 30), stop) {
		t.Fatal("warning blocked signing")
	}
}

func TestRelayDoesNotResubmitRejectedResponse(t *testing.T) {
	s, r, _ := session(t)
	s.Agent.Requests = &config.Route{Pod: "worker", Kubectl: []string{"kubectl"}}
	client := access.Client{Agent: s.Agent, Planes: []config.Target{{Name: "alpha"}}}
	rejected := false
	client.Plane = func(config.Target, string, []byte) ([]byte, int) {
		if rejected {
			return []byte("unexpected"), 0
		}
		rejected = true
		return nil, 4
	}
	s.Call = func(op, id string, body []byte) ([]byte, error) {
		if op == "show" {
			return json.Marshal(r)
		}
		return client.Call(op, id, body)
	}
	if err := s.Deny(r.ID); access.Code(err) != 4 {
		t.Fatalf("lost conflict: %v", err)
	}
}

func TestFailedUnlockLeavesNoReceipt(t *testing.T) {
	s, r, _ := session(t)
	s.Call = func(string, string, []byte) ([]byte, error) { return json.Marshal(r) }
	failed := errors.New("locked")
	s.Unlock = func() error { return failed }
	if err := s.Grant(r.ID, 0); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if _, err := s.Store.Read(r.Agent, r.ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestCannotSignWithoutSavingReceipt(t *testing.T) {
	s, r, _ := session(t)
	s.Store = receipt.Store(t.TempDir() + "/not-a-dir")
	if err := os.WriteFile(string(s.Store), nil, 0600); err != nil {
		t.Fatal(err)
	}
	s.Call = func(op, id string, body []byte) ([]byte, error) { return json.Marshal(r) }
	s.Sign = func(cert.Spec) (string, error) { t.Fatal("signed without a receipt"); return "", nil }
	if s.Grant(r.ID, 0) == nil {
		t.Fatal("missing receipt")
	}
}

func TestOfflineListIncludesExpiredDeliveredGrantsAcrossResidents(t *testing.T) {
	s, _, out := session(t)
	r := receipt.Record{Agent: "jade", ID: "older", State: "delivered", Spec: cert.Spec{Principals: []string{"jade:alpha"}, Before: time.Unix(0, 0)}}
	if err := s.Store.Save(r, true); err != nil {
		t.Fatal(err)
	}
	s.Call = func(string, string, []byte) ([]byte, error) { return nil, errors.New("offline") }
	if s.List() == nil {
		t.Fatal("offline")
	}
	for _, want := range []string{"この端末で許可した分だけ", "jade:alpha", "期限切れ", "閉じていない", "--agent jade revoke older"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %s: %s", want, out)
		}
	}
}

func TestListEscapesUntrustedTerminalText(t *testing.T) {
	s, r, out := session(t)
	s.Call = func(op, id string, body []byte) ([]byte, error) {
		return json.Marshal(map[string]any{"version": 1, "requests": []access.Request{r}})
	}
	if err := s.List(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "修理") || strings.ContainsAny(got, "\x1b\u202e") || strings.Contains(got, "修理\n") {
		t.Errorf("%q", got)
	}
}

func TestListKeepsSSHAndKubeVisibleBesideUnknownKinds(t *testing.T) {
	s, r, out := session(t)
	k := access.Request{RequestFields: r.RequestFields, Kube: access.KubeRequest{Permission: "repair"}}
	k.ID, k.Kind = "req-8", "kube"
	future := struct {
		access.RequestFields
		Future map[string]string `json:"future"`
	}{r.RequestFields, map[string]string{"scope": "hidden"}}
	future.ID, future.Kind = "req-9", "future"
	s.Call = func(string, string, []byte) ([]byte, error) {
		return json.Marshal(map[string]any{"version": 1, "requests": []any{r, future, k}})
	}
	if err := s.List(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"req-7 pending ssh", "alpha", "req-9", "更新", "req-8 pending kube", "repair"} {
		if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "hidden") {
			t.Fatal(out.String())
		}
	}
}

func TestDenySendsOnlyReasonAndEnvelope(t *testing.T) {
	for _, kind := range []string{"ssh", "kube"} {
		s, r, out := session(t)
		if kind == "kube" {
			r.Kind, r.SSH, r.Kube.Permission = kind, access.SSHRequest{}, "repair"
		}
		s.In = strings.NewReader("見送り\n")
		s.Call = func(op, id string, body []byte) ([]byte, error) {
			if op == "show" {
				return json.Marshal(r)
			}
			var got map[string]any
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != 5 || got["decision"] != "denied" || got["reason"] != "見送り" || got["kind"] != kind || got["id"] != r.ID || got["version"] != float64(1) {
				t.Fatal("wrong denial")
			}
			r.Status, r.Response = "denied", body
			return json.Marshal(r)
		}
		if err := s.Deny(r.ID); err != nil || !strings.Contains(out.String(), kind) {
			t.Fatal(err, out)
		}
	}
}
