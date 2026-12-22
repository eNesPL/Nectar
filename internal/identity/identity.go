package identity

import (
	"crypto/tls"
	"time"

	"golang.org/x/crypto/ssh"
)

// Identity holds the persistent per-instance persona fingerprint (keys, certs, banners, OS metadata).
type Identity struct {
	Persona          string
	Hostname         string
	Domain           string
	Uname            string
	SSHServerVersion string
	NginxVersion     string
	BootTime         time.Time
	VFSProfile       string
	SSHSigners       []ssh.Signer
	TLSCert          tls.Certificate
}

// LoadOrCreate loads an existing identity from dataDir/identity or generates a new one for persona.
// Changing persona on an existing identity requires regen=true.
func LoadOrCreate(dataDir, persona string, regen bool) (*Identity, error) { panic("TODO") }
