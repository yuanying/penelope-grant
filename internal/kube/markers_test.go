package kube

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
	"github.com/yuanying/penelope-grant/internal/receipt"
)

func TestExpiredMarkerStillBlocksSigning(t *testing.T) {
	s := example()
	s.run = func(_ time.Duration, args []string, _ []byte) ([]byte, int) {
		if !strings.HasSuffix(strings.Join(args, " "), " show") {
			t.Fatal("reached destination despite existing marker")
		}
		return []byte("[" + marker + "]"), 0
	}
	err := s.Grant("repair", time.Hour, "")
	if err == nil || !strings.Contains(err.Error(), "mac-20260101-abcd") {
		t.Fatal(err)
	}
}

func TestRevokeByIDUsesMarkerAndConfiguredRoute(t *testing.T) {
	s := example()
	agents := []config.Agent{s.Agent}
	s.Agent = config.Agent{}
	var route string
	s.run = func(_ time.Duration, args []string, _ []byte) ([]byte, int) {
		cmd := strings.Join(args, " ")
		switch {
		case strings.Contains(cmd, "192.0.2.2"):
			return nil, 255
		case strings.HasSuffix(cmd, " show"):
			return []byte("[" + marker + "]"), 0
		case strings.HasSuffix(cmd, " revoke iris repair"):
			return []byte(`{"closed":true}`), 0
		default:
			route = cmd
			return nil, 255
		}
	}
	if handled, err := s.RevokeID("mac-20260101-abcd", agents, ""); err != nil || !handled {
		t.Fatal(err)
	}
	if !strings.Contains(route, "admin@192.0.2.1") || !strings.Contains(route, "patch secret windows") {
		t.Fatal("wrong cleanup destination")
	}
}

func TestRevokeRequestIDLeavesLocalSSHReceiptToNodeEvenOffline(t *testing.T) {
	s := example()
	s.Store = receipt.Store(t.TempDir() + "/receipts")
	if err := s.Store.Save(receipt.Record{Agent: "iris", ID: "req-7", State: "uncertain"}, true); err != nil {
		t.Fatal(err)
	}
	s.run = func(time.Duration, []string, []byte) ([]byte, int) {
		t.Fatal("SSH revocation depended on the issuer")
		return nil, 255
	}
	handled, err := s.RevokeID("req-7", []config.Agent{s.Agent}, "iris")
	if handled || err != nil {
		t.Fatal(handled, err)
	}
}

func TestUnverifiedMarkersAllowSSHLookupOnlyForRequestIDs(t *testing.T) {
	for _, reply := range []struct {
		body string
		code int
	}{{"", 255}, {`[{}]`, 0}} {
		s := example()
		s.Store = receipt.Store(t.TempDir() + "/receipts")
		s.run = func(time.Duration, []string, []byte) ([]byte, int) { return []byte(reply.body), reply.code }
		for _, id := range []string{"mac-123", "file-123"} {
			if _, err := s.RevokeID(id, []config.Agent{s.Agent}, "iris"); err == nil {
				t.Fatal("direct grant fell through to SSH", id)
			}
		}
		handled, err := s.RevokeID("req-7", []config.Agent{s.Agent}, "iris")
		if handled || err != nil || !strings.Contains(fmt.Sprint(s.Out), "kube の印を確認できません") {
			t.Fatal(handled, err, s.Out)
		}
	}
}

func TestRevokeRequestIDClosesOnlyMatchingResidentMarker(t *testing.T) {
	for _, selected := range []string{"", "iris", "jade"} {
		s := example()
		s.Store = receipt.Store(t.TempDir() + "/receipts")
		var closed string
		s.run = func(_ time.Duration, args []string, _ []byte) ([]byte, int) {
			cmd := strings.Join(args, " ")
			if strings.HasSuffix(cmd, " show") {
				return []byte("[" + strings.Replace(marker, "mac-20260101-abcd", "req-8", 1) + "]"), 0
			}
			if _, pair, found := strings.Cut(cmd, " revoke "); found {
				closed = pair
				return []byte(`{"closed":true}`), 0
			}
			return nil, 0
		}
		handled, err := s.RevokeID("req-8", []config.Agent{s.Agent, {Name: "jade"}}, selected)
		if selected == "jade" {
			if err == nil || closed != "" {
				t.Fatal("closed another resident's marker")
			}
		} else if !handled || err != nil || closed != "iris repair" {
			t.Fatal(handled, err, closed)
		}
	}
}

func TestListIncludesOtherResidents(t *testing.T) {
	s := example()
	s.Agent.Name = "jade"
	s.run = func(time.Duration, []string, []byte) ([]byte, int) { return []byte("[" + marker + "]"), 0 }
	if err := s.List(); err != nil || !strings.Contains(fmt.Sprint(s.Out), "iris repair") {
		t.Fatal(err, s.Out)
	}
}

func TestRevokeAllContinuesAfterFailureAndCleansOnRespondingPlane(t *testing.T) {
	s := example()
	s.Kube.Permissions = append(s.Kube.Permissions, config.Permission{Agent: "jade", Name: "repair", Secret: "jade-windows"}, config.Permission{Agent: "iris", Name: "inspect"})
	s.run = func(_ time.Duration, args []string, _ []byte) ([]byte, int) {
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, "192.0.2.3") && strings.HasSuffix(cmd, "revoke jade repair") {
			return []byte(`{"closed":true}`), 0
		}
		if strings.Contains(cmd, "patch secret jade-windows") {
			if !strings.Contains(cmd, "-l keeper 192.0.2.3 cat | kubectl") {
				t.Fatal("wrong cleanup route")
			}
			return nil, 0
		}
		if strings.HasSuffix(cmd, "revoke iris inspect") {
			return []byte(`{"closed":true}`), 0
		}
		return nil, 255
	}
	s.Planes[1].Admin = "keeper"
	agents := []config.Agent{s.Agent, {Name: "jade", Kubectl: []string{"kubectl"}}}
	err := s.RevokeAll(agents)
	view := fmt.Sprint(s.Out)
	if err == nil || !strings.Contains(view, "jade repair: 閉じた") || !strings.Contains(view, "90 秒") || !strings.Contains(view, "iris inspect: 閉じた") {
		t.Fatal(err, view)
	}
}
