package access_test

import (
	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/config"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPendingBindsRequestToLookupAndClock(t *testing.T) {
	data, err := os.ReadFile("testdata/request.json")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 7, 0, 0, 0, time.UTC)
	a := config.Agent{Name: "iris", Kinds: []string{"ssh"}}
	if _, err := access.Pending(data, a, "req-7", now); err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{
		`"version": 1`: `"version": 2`, "req-7": "req-8", "iris": "jade", `"kind": "ssh"`: `"kind": "exec"`,
		"pending": "withdrawn", "120": "481", "ssh-ed25519 ": "no-pty ssh-ed25519 ", `"alpha"`: `"alpha","alpha"`, `"plan": null,`: "", "none": "unknown",
		"24T06": "25T06", `"ssh": {`: `"kube":null,"ssh": {`,
	} {
		if _, err := access.Pending([]byte(strings.Replace(string(data), from, to, 1)), a, "req-7", now); err == nil {
			t.Errorf("accepted %q", to)
		}
	}
	if _, err := access.Pending(data, a, "req-7", now.Add(23*time.Hour)); err == nil {
		t.Error("expired")
	}
}

func TestDirectKubeIDsRemainReadableButCannotBeAnswered(t *testing.T) {
	data, err := os.ReadFile("testdata/request.json")
	if err != nil {
		t.Fatal(err)
	}
	a := config.Agent{Name: "iris", Kinds: []string{"ssh"}}
	for _, id := range []string{"mac-123", "file-123"} {
		row := []byte(strings.Replace(string(data), "req-7", id, 1))
		r, err := access.Show(row, a, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := access.Pending(row, a, id, r.Created); err == nil {
			t.Errorf("accepted %s", id)
		}
	}
}

func TestListAcceptsNextLineAsNonblankLikeBackend(t *testing.T) {
	a := config.Agent{Name: "iris", Kinds: []string{"ssh"}}
	body := []byte(`{"version":1,"requests":[{"version":1,"id":"req-8","kind":"kube","agent":"iris","status":"pending",
		"created_at":"2026-12-23T06:00:00Z","expires_at":"2026-12-24T06:00:00Z",
		"duration_minutes":60,"reason":"\u0085","plan":null,"review":"none","kube":{"permission":"repair"}}]}`)
	if rows, err := access.List(body, a); err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
}

func TestKubeRequiresOnlyOnePermissionAndNoSSHFields(t *testing.T) {
	const request = `{"version":1,"id":"req-8","kind":"kube","agent":"iris","status":"pending",
		"created_at":"2026-12-23T06:00:00Z","expires_at":"2026-12-24T06:00:00Z",
		"duration_minutes":60,"reason":"repair","plan":null,"review":"none",`
	a := config.Agent{Name: "iris", Kinds: []string{"ssh"}}
	for _, permission := range []string{"repair", "1" + strings.Repeat("-", 39)} {
		if _, err := access.Show([]byte(request+`"kube":{"permission":"`+permission+`"}}`), a, "req-8"); err != nil {
			t.Fatal(err)
		}
	}
	for _, fields := range []string{
		`"kube":{"permission":"repair"},"ssh":null`,
		`"kube":{"permission":"repair"},"ssh":{}`,
		`"kube":{"permission":"repair","context":"other"}`,
		`"kube":{"permission":"repair"},"other":true`,
		`"kube":{"permission":"-repair"}`,
		`"kube":{"permission":"` + strings.Repeat("a", 41) + `"}`,
		`"kube":{}`,
	} {
		if _, err := access.Show([]byte(request+fields+"}"), a, "req-8"); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
}

func TestRelayRetriesSameResponseOnlyOnConnectionFailureOrExitOne(t *testing.T) {
	for _, code := range []int{1, 2, 3, 4, 5, 255, -1} {
		c := access.Client{Agent: config.Agent{Namespace: "lab", Pod: "delivery", Kubectl: []string{"other"}, Requests: &config.Route{Kubectl: []string{"kubectl"}, Pod: "helper-0"}}, Planes: []config.Target{{Name: "alpha"}, {Name: "beta"}}}
		c.Plane = func(p config.Target, command string, input []byte) ([]byte, int) {
			if command != "kubectl -n lab exec -i helper-0 -c backend -- penelope-access respond req-7" || string(input) != "{}" {
				t.Fatal(command, string(input))
			}
			if p.Name == "alpha" {
				return nil, code
			}
			return []byte("confirmed"), 0
		}
		got, err := c.Call("respond", "req-7", []byte("{}"))
		if code == 1 || code == 255 {
			if err != nil || string(got) != "confirmed" {
				t.Fatal(code, err)
			}
		} else if err == nil || code >= 2 && code <= 4 && access.Code(err) != code {
			t.Fatal(code, err)
		}
	}
}

func TestSSHTransportDisablesForwardingAndReportsConflict(t *testing.T) {
	script := t.TempDir() + "/ssh"
	err := os.WriteFile(script, []byte(`#!/bin/sh
case "$*" in
 *"-a "*"StrictHostKeyChecking=yes "*"admin@192.0.2.1 sudo -n kubectl -n lab exec -i helper-0 -c backend -- penelope-access respond req-7") ;;
 *) exit 1;;
esac
read -r body || :
[ "$body" = '{}' ] || exit 2
echo 'conflict' >&2
exit 4
`), 0700)
	if err != nil {
		t.Fatal(err)
	}
	c := access.Client{SSH: script, Agent: config.Agent{Destination: "admin@192.0.2.1", Kubectl: []string{"sudo", "-n", "kubectl"}, Namespace: "lab", Pod: "helper-0"}}
	if _, err := c.Call("respond", "req-7", []byte("{}")); access.Code(err) != 4 {
		t.Fatalf("want conflict, got %v", err)
	}
}
