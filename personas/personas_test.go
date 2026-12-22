package personas

import (
	"slices"
	"strings"
	"testing"
)

func TestListAndLoadAllPersonas(t *testing.T) {
	names, err := List()
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	want := []string{"ai-cloud-node", "iot-edge-gateway", "web-app-stack"}
	if !slices.Equal(names, want) {
		t.Fatalf("List() = %v, want %v", names, want)
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			p, err := Load(name)
			if err != nil {
				t.Fatalf("Load(%q) error: %v", name, err)
			}
			if p.Name != name {
				t.Errorf("Name = %q, want %q", p.Name, name)
			}
			if p.Description == "" || p.OSName == "" || p.Uname == "" {
				t.Errorf("missing description/os_name/uname in %q", name)
			}
			if p.SSHServerVersion == "" || !strings.HasPrefix(p.SSHServerVersion, "SSH-2.0-") {
				t.Errorf("invalid ssh_server_version %q", p.SSHServerVersion)
			}
			if p.NginxVersion == "" {
				t.Errorf("missing nginx_version in %q", name)
			}
			if p.VFSProfile != "linux" && p.VFSProfile != "router" {
				t.Errorf("unexpected vfs_profile %q", p.VFSProfile)
			}
			for _, d := range p.Domains {
				dl := strings.ToLower(d)
				if dl == "localhost" || strings.HasSuffix(dl, ".localhost") {
					t.Errorf("domain %q must not be localhost", d)
				}
			}
			if len(p.DefaultPorts) == 0 {
				t.Errorf("default_ports must not be empty")
			}
		})
	}
}

func TestPersonaModuleMembership(t *testing.T) {
	ai, err := Load("ai-cloud-node")
	if err != nil {
		t.Fatal(err)
	}
	if !ai.AllowsModule("ollama") || !ai.AllowsModule("mcp") || !ai.AllowsModule("k8s") {
		t.Errorf("ai-cloud-node should allow ollama, mcp, k8s")
	}
	if ai.AllowsModule("modbus") || ai.AllowsModule("telnet") {
		t.Errorf("ai-cloud-node should not allow modbus or telnet")
	}

	iot, err := Load("iot-edge-gateway")
	if err != nil {
		t.Fatal(err)
	}
	if iot.VFSProfile != "router" {
		t.Errorf("iot-edge-gateway vfs_profile = %q, want router", iot.VFSProfile)
	}
	if !iot.AllowsModule("telnet") || !iot.AllowsModule("adb") || !iot.AllowsModule("modbus") {
		t.Errorf("iot-edge-gateway should allow telnet, adb, modbus")
	}
}

func TestLoadInvalidNames(t *testing.T) {
	for _, bad := range []string{"", "../ai-cloud-node", "a/b", "nonexistent", "custom"} {
		if _, err := Load(bad); err == nil {
			t.Errorf("Load(%q) expected error, got nil", bad)
		}
	}
}
