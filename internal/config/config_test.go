package config_test

import (
	"github.com/yuanying/penelope-grant/internal/config"
	"os"
	"strings"
	"testing"
)

func TestRejectUnsafeConfig(t *testing.T) {
	data, err := os.ReadFile("../../docs/example.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Decode(data); err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string][2]string{
		"issuer principal":      {"\"iris\"", "\"kube-issuer\""},
		"issuer account":        {`"operator"`, `"penelope-issuer"`},
		"issuer name":           {`"iris"`, `"penelope-issuer"`},
		"unknown control plane": {`"control_plane": ["alpha"]`, `"control_plane": ["beta"]`},
		"unknown field":         {`"port": 22`, `"port": 22,"other": 1`},
		"ambiguous field":       {`"port": 22`, `"port":22,"port":2222`},
		"missing admin":         {`"admin": "keeper",`, ""},
		"admin injection":       {`"keeper"`, `"a;true"`},
		"resident is admin":     {`"keeper"`, `"operator"`},
		"missing source":        {`"source": "192.0.2.1/32",`, ""},
		"shell syntax":          {`"k3s"`, `"k3s;true"`},
		"root":                  {`"operator"`, `"root"`},
		"admin":                 {`"operator"`, `"ubuntu"`},
		"owner":                 {`"operator"`, `"yuanying"`},
		"wrong CA type":         {"sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUAAAAIc3NoOmRlbW8=", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOi18EAXiNl+WoYQih/BjD8o4AuIiVtICFaQ0SRbAz/g"},
		"non-canonical CIDR":    {"192.0.2.1/32", "192.0.2.1/24"},
		"wrong host key":        {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOi18EAXiNl+WoYQih/BjD8o4AuIiVtICFaQ0SRbAz/g", "ssh-ed25519 invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(string(data), pair[0], pair[1], 1)
			if _, err := config.Decode([]byte(bad)); err == nil {
				t.Fatal("accepted unsafe configuration")
			}
		})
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
