package personas

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// FS embeds all built-in persona YAML definitions.
//
//go:embed *.yaml
var FS embed.FS

// Persona defines a coherent host fingerprint profile matching DESIGN.md section 3.6.
type Persona struct {
	Name             string         `yaml:"name"`
	Description      string         `yaml:"description"`
	OSName           string         `yaml:"os_name"`
	Uname            string         `yaml:"uname"`
	SSHServerVersion string         `yaml:"ssh_server_version"`
	NginxVersion     string         `yaml:"nginx_version"`
	VFSProfile       string         `yaml:"vfs_profile"`
	HostnamePrefixes []string       `yaml:"hostname_prefixes"`
	Domains          []string       `yaml:"domains"`
	AllowedModules   []string       `yaml:"allowed_modules"`
	DefaultPorts     map[string]int `yaml:"default_ports"`
}

// AllowsModule reports whether moduleName is part of the persona's coherent service mix.
func (p *Persona) AllowsModule(moduleName string) bool {
	for _, m := range p.AllowedModules {
		if m == moduleName {
			return true
		}
	}
	return false
}

// Validate checks that the persona definition has all required fields and safe values.
func (p *Persona) Validate() error {
	if p == nil {
		return fmt.Errorf("persona is nil")
	}
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("persona name is required")
	}
	if strings.TrimSpace(p.OSName) == "" {
		return fmt.Errorf("persona %q: os_name is required", p.Name)
	}
	if strings.TrimSpace(p.Uname) == "" {
		return fmt.Errorf("persona %q: uname is required", p.Name)
	}
	if strings.TrimSpace(p.SSHServerVersion) == "" {
		return fmt.Errorf("persona %q: ssh_server_version is required", p.Name)
	}
	if strings.TrimSpace(p.NginxVersion) == "" {
		return fmt.Errorf("persona %q: nginx_version is required", p.Name)
	}
	if p.VFSProfile != "linux" && p.VFSProfile != "router" {
		return fmt.Errorf("persona %q: invalid vfs_profile %q (want linux or router)", p.Name, p.VFSProfile)
	}
	if len(p.HostnamePrefixes) == 0 {
		return fmt.Errorf("persona %q: hostname_prefixes must not be empty", p.Name)
	}
	if len(p.Domains) == 0 {
		return fmt.Errorf("persona %q: domains must not be empty", p.Name)
	}
	for _, d := range p.Domains {
		dl := strings.ToLower(strings.TrimSpace(d))
		if dl == "" || dl == "localhost" || strings.HasSuffix(dl, ".localhost") {
			return fmt.Errorf("persona %q: invalid domain %q", p.Name, d)
		}
	}
	if len(p.AllowedModules) == 0 {
		return fmt.Errorf("persona %q: allowed_modules must not be empty", p.Name)
	}
	for mod, port := range p.DefaultPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("persona %q: invalid default port %d for module %q", p.Name, port, mod)
		}
	}
	return nil
}

// List returns the sorted names of all embedded personas.
func List() ([]string, error) {
	entries, err := fs.ReadDir(FS, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded personas dir: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		names = append(names, strings.TrimSuffix(entry.Name(), ".yaml"))
	}
	sort.Strings(names)
	return names, nil
}

// Load parses and validates the named embedded persona YAML file.
func Load(name string) (*Persona, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("invalid persona name %q", name)
	}
	data, err := FS.ReadFile(name + ".yaml")
	if err != nil {
		return nil, fmt.Errorf("load persona %q: %w", name, err)
	}
	var p Persona
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse persona %q: %w", name, err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}
