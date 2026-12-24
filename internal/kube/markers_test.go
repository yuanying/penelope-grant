package kube

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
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
	if err := s.ByID("mac-20260101-abcd", agents, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(route, "admin@192.0.2.1") || !strings.Contains(route, "patch secret windows") {
		t.Fatal("wrong cleanup destination")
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
