package identity

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadOrCreateGenerateReloadAndRegen(t *testing.T) {
	dir := t.TempDir()

	id1, err := LoadOrCreate(dir, "ai-cloud-node", false)
	if err != nil {
		t.Fatalf("LoadOrCreate generate error: %v", err)
	}

	// Verify expected files exist.
	idDir := filepath.Join(dir, "identity")
	for _, f := range []string{"identity.json", "ssh_host_ed25519_key", "ssh_host_rsa_key", "tls.crt", "tls.key"} {
		if _, err := os.Stat(filepath.Join(idDir, f)); err != nil {
			t.Errorf("missing expected identity file %s: %v", f, err)
		}
	}

	// Verify SSH signers include ed25519 and rsa.
	if len(id1.SSHSigners) != 2 {
		t.Fatalf("len(SSHSigners) = %d, want 2", len(id1.SSHSigners))
	}
	keyTypes := map[string]bool{}
	for _, s := range id1.SSHSigners {
		keyTypes[s.PublicKey().Type()] = true
	}
	if !keyTypes["ssh-ed25519"] || !keyTypes["ssh-rsa"] {
		t.Errorf("expected both ssh-ed25519 and ssh-rsa signers, got %v", keyTypes)
	}

	// Verify persona metadata and uname consistency.
	if id1.Persona != "ai-cloud-node" {
		t.Errorf("Persona = %q, want ai-cloud-node", id1.Persona)
	}
	if id1.VFSProfile != "linux" {
		t.Errorf("VFSProfile = %q, want linux", id1.VFSProfile)
	}
	if !strings.Contains(id1.Uname, id1.Hostname) {
		t.Errorf("Uname %q does not contain Hostname %q", id1.Uname, id1.Hostname)
	}
	if id1.BootTime.IsZero() || id1.BootTime.After(time.Now().Add(-7*24*time.Hour)) {
		t.Errorf("BootTime %v should be in the past (>7d ago)", id1.BootTime)
	}

	// Verify TLS cert CN/SAN match hostname.domain and never contain localhost.
	leaf, err := x509.ParseCertificate(id1.TLSCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse TLS cert leaf: %v", err)
	}
	wantFQDN := id1.Hostname + "." + id1.Domain
	if leaf.Subject.CommonName != wantFQDN {
		t.Errorf("cert CN = %q, want %q", leaf.Subject.CommonName, wantFQDN)
	}
	if strings.Contains(strings.ToLower(leaf.Subject.CommonName), "localhost") {
		t.Errorf("cert CN must not contain localhost: %q", leaf.Subject.CommonName)
	}
	hasFQDN := false
	for _, san := range leaf.DNSNames {
		if strings.Contains(strings.ToLower(san), "localhost") {
			t.Errorf("cert SAN must not contain localhost: %q", san)
		}
		if san == wantFQDN {
			hasFQDN = true
		}
	}
	if !hasFQDN {
		t.Errorf("cert DNSNames %v missing FQDN %q", leaf.DNSNames, wantFQDN)
	}

	// Reload returns identical identity.
	id2, err := LoadOrCreate(dir, "ai-cloud-node", false)
	if err != nil {
		t.Fatalf("LoadOrCreate reload error: %v", err)
	}
	if id2.Hostname != id1.Hostname || id2.Domain != id1.Domain || id2.Uname != id1.Uname || !id2.BootTime.Equal(id1.BootTime) {
		t.Errorf("reloaded metadata differs: got %+v, want %+v", id2, id1)
	}
	for i := range id1.SSHSigners {
		if !bytes.Equal(id1.SSHSigners[i].PublicKey().Marshal(), id2.SSHSigners[i].PublicKey().Marshal()) {
			t.Errorf("reloaded SSH key %d differs", i)
		}
	}
	if !bytes.Equal(id1.TLSCert.Certificate[0], id2.TLSCert.Certificate[0]) {
		t.Errorf("reloaded TLS cert differs")
	}

	// Persona mismatch without regen must fail.
	if _, err := LoadOrCreate(dir, "iot-edge-gateway", false); err == nil {
		t.Fatalf("expected error changing persona without regen=true")
	}

	// Persona mismatch with regen=true succeeds and updates metadata/keys.
	id3, err := LoadOrCreate(dir, "iot-edge-gateway", true)
	if err != nil {
		t.Fatalf("LoadOrCreate regen error: %v", err)
	}
	if id3.Persona != "iot-edge-gateway" || id3.VFSProfile != "router" {
		t.Errorf("regen persona/profile wrong: %q / %q", id3.Persona, id3.VFSProfile)
	}
	if bytes.Equal(id1.TLSCert.Certificate[0], id3.TLSCert.Certificate[0]) {
		t.Errorf("expected new TLS cert after regen=true")
	}
	if bytes.Equal(id1.SSHSigners[0].PublicKey().Marshal(), id3.SSHSigners[0].PublicKey().Marshal()) {
		t.Errorf("expected new ed25519 SSH key after regen=true")
	}
}
