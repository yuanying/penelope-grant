package node

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/cert"
	"github.com/yuanying/penelope-grant/internal/config"
	"github.com/yuanying/penelope-grant/internal/receipt"
)

func fixture(t *testing.T) (Session, receipt.Record) {
	t.Helper()
	data, err := os.ReadFile("../../docs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	a := c.Agents[0]
	target := a.Targets[0]
	rec := receipt.Record{Agent: a.Name, ID: "req-7", State: "uncertain",
		Spec:  cert.Spec{ID: "iris/req-7", PublicKey: target.HostKeys[0], CA: c.CAs[0].PublicKey, Principals: []string{"iris:alpha"}},
		Hosts: []access.Host{{Name: target.Name, Address: target.Address, Port: target.Port, User: a.User, HostKeys: target.HostKeys}}}
	return Session{Agent: a, CAs: c.CAs, Store: receipt.Store(t.TempDir() + "/records"), Out: new(bytes.Buffer)}, rec
}

func TestRevokeCAClosesOnlyReceiptsSignedByRevokedCA(t *testing.T) {
	for _, tc := range []struct {
		name            string
		signer, revoked int
		want            string
	}{
		{"Mac", 0, 0, "closed"},
		{"another CA", 0, 1, "uncertain"},
		{"expired file CA", 1, 1, "closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r := fixture(t)
			s.CAs[1].Expires = "2000-01-01"
			r.Spec.CA = s.CAs[tc.signer].PublicKey
			selected := s.CAs[tc.revoked]
			if err := s.Store.Save(r, true); err != nil {
				t.Fatal(err)
			}
			s.remote = func(_ config.Target, req request) error {
				if req.Op != "revoke" || req.Key != selected.PublicKey {
					t.Fatalf("unexpected revocation: %+v", req)
				}
				return nil
			}
			if err := s.RevokeCA([]config.Agent{s.Agent}, selected.Label, func([]config.Agent) error { return nil }); err != nil {
				t.Fatal(err)
			}
			saved, err := s.Store.Read(r.Agent, r.ID)
			if err != nil || saved.State != tc.want {
				t.Fatalf("state = %q, want %q, err = %v", saved.State, tc.want, err)
			}
		})
	}
}

func TestRevokeCAContinuesThroughAllResidentsAndIssuersBeforeMarkers(t *testing.T) {
	s, r := fixture(t)
	r.Spec.CA = "selected"
	if err := s.Store.Save(r, true); err != nil {
		t.Fatal(err)
	}
	s.CAs = append(s.CAs, config.CA{Label: "lost", PublicKey: "selected"})
	s.Kube = &config.Kube{Cluster: "demo"}
	s.Planes = []config.Target{{Name: "alpha"}, {Name: "beta"}}
	s.Agent.Targets = append(s.Agent.Targets, config.Target{Name: "beta"})
	other := s.Agent
	other.Name, other.User = "rose", "visitor"
	agents := []config.Agent{s.Agent, {Name: "jade"}, other}
	down := errors.New("offline")
	var calls []string
	s.remote = func(target config.Target, req request) error {
		if req.Op != "revoke" || req.Key != "selected" {
			t.Fatalf("unexpected revocation: %+v", req)
		}
		calls = append(calls, req.Agent+"/"+target.Name)
		if target.Name == "alpha" {
			return down
		}
		return nil
	}
	err := s.RevokeCA(agents, "lost", func(all []config.Agent) error {
		for _, a := range all {
			calls = append(calls, "markers/"+a.Name)
		}
		return nil
	})
	if !errors.Is(err, down) || strings.Join(calls, " ") != "iris/alpha iris/beta rose/alpha rose/beta kube-issuer/alpha kube-issuer/beta markers/iris markers/jade markers/rose" {
		t.Fatal(calls, err)
	}
	saved, err := s.Store.Read(r.Agent, r.ID)
	if err != nil || saved.State != r.State {
		t.Fatal(saved, err)
	}
}

func TestRevokeIDCannotRevokeConfiguredCA(t *testing.T) {
	s, r := fixture(t)
	s.CAs = append(s.CAs, config.CA{PublicKey: r.Spec.PublicKey})
	if err := s.Store.Save(r, true); err != nil {
		t.Fatal(err)
	}
	s.remote = func(config.Target, request) error { t.Fatal("revoked CA"); return nil }
	if err := s.Run([]string{"revoke", r.ID}); err == nil {
		t.Fatal("accepted CA")
	}
}

func TestOfflineRevokeClosesUncertainGrantOnlyAfterEveryHost(t *testing.T) {
	s, r := fixture(t)
	b := s.Agent.Targets[0]
	b.Name, b.Address = "beta", "192.0.2.3"
	s.Agent.Targets = append(s.Agent.Targets, b)
	h := r.Hosts[0]
	h.Name, h.Address = b.Name, b.Address
	r.Hosts = append(r.Hosts, h)
	r.Spec.Principals = append(r.Spec.Principals, "iris:beta")
	if err := s.Store.Save(r, true); err != nil {
		t.Fatal(err)
	}
	down := true
	s.remote = func(target config.Target, req request) error {
		if req.Key != r.Spec.PublicKey {
			t.Fatal("wrong key")
		}
		if down && target.Name == "alpha" {
			return errors.New("offline")
		}
		return nil
	}
	if s.Run([]string{"revoke", r.ID}) == nil || !strings.Contains(s.Out.(*bytes.Buffer).String(), "beta: 閉じた") {
		t.Fatal("missing partial failure")
	}
	saved, err := s.Store.Read(r.Agent, r.ID)
	if err != nil || saved.State != "uncertain" {
		t.Fatal(saved.State, err)
	}
	down = false
	if err := s.Run([]string{"revoke", r.ID}); err != nil {
		t.Fatal(err)
	}
	saved, err = s.Store.Read(r.Agent, r.ID)
	if err != nil || saved.State != "closed" {
		t.Fatal(saved.State, err)
	}
}

func TestMissingReceiptUsesHistoricalShowButNeverItsDestination(t *testing.T) {
	s, r := fixture(t)
	data, err := os.ReadFile("../access/testdata/request.json")
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte("pending"), []byte("granted"), 1)
	s.Call = func(op, id string, _ []byte) ([]byte, error) {
		if op != "show" || id != r.ID {
			t.Fatal(op, id)
		}
		return data, nil
	}
	var addr, key string
	s.remote = func(target config.Target, req request) error { addr, key = target.Address, req.Key; return nil }
	if err := s.Run([]string{"revoke", r.ID}); err != nil || addr != "192.0.2.2" || !bytes.Contains(data, []byte(key)) || key == "" {
		t.Fatal(addr, key, err)
	}
	data = bytes.Replace(data, []byte("alpha"), []byte("unknown"), 1)
	if s.Run([]string{"revoke", r.ID}) == nil {
		t.Fatal("unknown target")
	}
}

func TestRevokeKubeRequestDoesNotSuggestRevokingAllCAs(t *testing.T) {
	s, _ := fixture(t)
	s.Call = func(string, string, []byte) ([]byte, error) {
		return []byte(`{"version":1,"id":"req-8","agent":"iris","status":"pending","kind":"kube",
			"created_at":"2026-12-23T06:00:00Z","expires_at":"2026-12-24T06:00:00Z",
			"duration_minutes":60,"reason":"repair","plan":null,"review":"none","kube":{"permission":"repair"}}`), nil
	}
	s.remote = func(config.Target, request) error { t.Fatal("attempted SSH revocation"); return nil }
	err := s.Run([]string{"revoke", "req-8"})
	if err == nil || strings.Contains(err.Error(), "--all") || !strings.Contains(err.Error(), "印") || !strings.Contains(err.Error(), "復旧後") {
		t.Fatal(err)
	}
}

func TestKubeOnlyEmergencyStopRevokesSharedIssuerCAOnEveryPlane(t *testing.T) {
	s, _ := fixture(t)
	s.Agent = config.Agent{Name: "jade"}
	s.Kube = &config.Kube{Cluster: "demo"}
	s.Planes = []config.Target{{Name: "alpha"}, {Name: "beta"}}
	var closed []string
	s.remote = func(target config.Target, req request) error {
		if req.Op != "all" || req.User != config.IssuerUser || len(req.CAs) == 0 {
			t.Fatal("expected issuer CA revocation")
		}
		closed = append(closed, target.Name)
		return nil
	}
	if err := s.Run([]string{"revoke", "--all"}); err != nil || strings.Join(closed, " ") != "alpha beta" {
		t.Fatal(closed, err)
	}
}

func TestEmergencyRevokeNeedsNeitherBackendNorCASecret(t *testing.T) {
	s, r := fixture(t)
	if err := s.Store.Save(r, true); err != nil {
		t.Fatal(err)
	}
	s.remote = func(target config.Target, req request) error {
		if req.Op != "all" || target.Name != "alpha" {
			t.Fatal(target.Name, req)
		}
		return nil
	}
	if err := s.Run([]string{"revoke", "--all"}); err != nil {
		t.Fatal(err)
	}
	saved, err := s.Store.Read(r.Agent, r.ID)
	if err != nil || saved.State != "closed" {
		t.Fatal(saved.State, err)
	}
}
