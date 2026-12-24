package config_test

import (
	"github.com/yuanying/penelope-grant/internal/config"
	"os"
	"strings"
	"testing"
	"time"
)

func TestExpiredFileCAStillAllowsLoadingForRevocation(t *testing.T) {
	data, err := os.ReadFile("../../docs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(string(data), `"cas": [`, `"cas": [{"label":"old","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOi18EAXiNl+WoYQih/BjD8o4AuIiVtICFaQ0SRbAz/g","expires":"2000-02-29"},`, 1)
	cfg, err := config.Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if until := cfg.CAs[0].Until(); !until.Equal(time.Date(2000, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal(until)
	}
	if _, err := config.Decode([]byte(strings.Replace(raw, "2000-02-29", "2001-02-29", 1))); err == nil {
		t.Fatal("invalid expiry")
	}
}

func TestRejectUnsafeConfig(t *testing.T) {
	data, err := os.ReadFile("../../docs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Decode(data); err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string][2]string{
		"null expiry on Mac":        {`"label": "demo"`, `"label": "demo", "expires": null`},
		"Mac expiry":                {`"label": "demo"`, `"label": "demo", "expires": "2027-01-01"`},
		"issuer principal":          {"\"iris\"", "\"kube-issuer\""},
		"issuer account":            {`"operator"`, `"penelope-issuer"`},
		"issuer name":               {`"iris"`, `"penelope-issuer"`},
		"unknown control plane":     {`"control_plane": ["alpha"]`, `"control_plane": ["beta"]`},
		"empty user on kube-only":   {`"kinds": []`, `"kinds": [], "user": ""`},
		"null targets on kube-only": {`"kinds": []`, `"kinds": [], "targets": null`},
		"ssh without destination":   {`"destination": "admin@192.0.2.1",`, ""},
		"unknown field":             {`"port": 22`, `"port": 22,"other": 1`},
		"ambiguous field":           {`"port": 22`, `"port":22,"port":2222`},
		"missing admin":             {`"admin": "keeper",`, ""},
		"admin injection":           {`"keeper"`, `"a;true"`},
		"resident is admin":         {`"keeper"`, `"operator"`},
		"overlapping sources":       {`"192.0.2.1/32"`, `["192.0.2.1/32","192.0.2.0/28"]`},
		"empty sources":             {`"192.0.2.1/32"`, `[]`},
		"second invalid source":     {`"192.0.2.1/32"`, `["192.0.2.1/32","192.0.2.3/31"]`},
		"comma in scalar":           {`"192.0.2.1/32"`, `"192.0.2.1/32,192.0.2.2/32"`},
		"requests on kube-only":     {`"kinds": []`, `"kinds": [],"requests":{"pod":"worker","kubectl":["kubectl"]}`},
		"null relay destination":    {`"pod": "helper-0"`, `"pod":"helper-0","requests":{"destination":null,"kubectl":["kubectl"],"pod":"worker"}`},
		"null route":                {`"pod": "helper-0"`, `"pod":"helper-0","requests":null`},
		"resident as relay login":   {`"pod": "helper-0"`, `"pod":"helper-0","requests":{"pod":"worker","kubectl":["kubectl"],"destination":"operator@192.0.2.2"}`},
		"missing source":            {`"source": "192.0.2.1/32",`, ""},
		"shell syntax":              {`"k3s"`, `"k3s;true"`},
		"root":                      {`"operator"`, `"root"`},
		"admin":                     {`"operator"`, `"ubuntu"`},
		"owner":                     {`"operator"`, `"yuanying"`},
		"file CA without expiry":    {"sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUAAAAIc3NoOmRlbW8=", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOi18EAXiNl+WoYQih/BjD8o4AuIiVtICFaQ0SRbAz/g"},
		"non-canonical CIDR":        {"192.0.2.1/32", "192.0.2.1/24"},
		"wrong host key":            {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOi18EAXiNl+WoYQih/BjD8o4AuIiVtICFaQ0SRbAz/g", "ssh-ed25519 invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(string(data), pair[0], pair[1], 1)
			if _, err := config.Decode([]byte(bad)); err == nil {
				t.Fatal("accepted unsafe configuration")
			}
		})
	}
}

func TestKubeOnlyNeedsPermissionButNoNodeAccount(t *testing.T) {
	data, err := os.ReadFile("../../docs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	a := config.Agent{Name: "opal", Namespace: "lab", Kubectl: []string{"/opt/bin/kubectl"}}
	cfg.Agents = append(cfg.Agents, a)
	if cfg.Validate() == nil {
		t.Fatal("no permission")
	}
	p := cfg.Kube.Permissions[0]
	p.Agent = a.Name
	cfg.Kube.Permissions = append(cfg.Kube.Permissions, p)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	last := &cfg.Agents[len(cfg.Agents)-1]
	last.User = "extra"
	if cfg.Validate() == nil {
		t.Fatal("unexpected node user")
	}
	last.User = ""
	last.Targets = cfg.Agents[0].Targets
	if cfg.Validate() == nil {
		t.Fatal("unexpected node targets")
	}
}

func TestRequestRouteDoesNotRequireDeliveryPodOrDestination(t *testing.T) {
	data, err := os.ReadFile("../../docs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(string(data), `"destination": "admin@192.0.2.1",`, "", 1)
	raw = strings.Replace(raw, `"pod": "helper-0"`, `"requests":{"kubectl":["kubectl"],"pod":"helper-0"}`, 1)
	cfg, err := config.Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Kube = nil
	cfg.Agents = cfg.Agents[:1]
	if cfg.Validate() == nil {
		t.Fatal("no route without control planes")
	}
}

func TestRequireDistinctResidentsAndExplicitSelection(t *testing.T) {
	data, err := os.ReadFile("../../docs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Agents = cfg.Agents[:1]
	cfg.Kube = nil
	other := cfg.Agents[0]
	other.Name = "jade"
	cfg.Agents = append(cfg.Agents, other)
	if cfg.Validate() == nil {
		t.Fatal("same node user")
	}
	cfg.Agents[1].User = "second"
	cfg.Agents[1].Pod = "helper-1"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Select(""); err == nil {
		t.Fatal("implicit resident")
	}
	cfg.Agents[1].Name = "iris"
	if cfg.Validate() == nil {
		t.Fatal("same resident")
	}
}
