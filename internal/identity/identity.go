package identity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nectar-honeypot/nectar/personas"
)

const (
	identityFileName = "identity.json"
	ed25519KeyFile   = "ssh_host_ed25519_key"
	rsaKeyFile       = "ssh_host_rsa_key"
	tlsCertFile      = "tls.crt"
	tlsKeyFile       = "tls.key"
	rsaKeyBits       = 3072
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

type metadata struct {
	Persona          string    `json:"persona"`
	Hostname         string    `json:"hostname"`
	Domain           string    `json:"domain"`
	Uname            string    `json:"uname"`
	SSHServerVersion string    `json:"ssh_server_version"`
	NginxVersion     string    `json:"nginx_version"`
	BootTime         time.Time `json:"boot_time"`
	VFSProfile       string    `json:"vfs_profile"`
}

// LoadOrCreate loads an existing identity from dataDir/identity or generates a new one for persona.
// Changing persona on an existing identity requires regen=true.
func LoadOrCreate(dataDir, persona string, regen bool) (*Identity, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("dataDir is required")
	}
	if strings.TrimSpace(persona) == "" {
		return nil, fmt.Errorf("persona is required")
	}

	dir := filepath.Join(dataDir, "identity")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create identity dir %q: %w", dir, err)
	}

	metaPath := filepath.Join(dir, identityFileName)
	if !regen {
		if _, err := os.Stat(metaPath); err == nil {
			return loadExisting(dir, persona)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat identity %q: %w", metaPath, err)
		}
	}

	return generateAndSave(dir, persona)
}

func loadExisting(dir, expectedPersona string) (*Identity, error) {
	metaBytes, err := os.ReadFile(filepath.Join(dir, identityFileName))
	if err != nil {
		return nil, fmt.Errorf("read identity metadata: %w", err)
	}
	var meta metadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return nil, fmt.Errorf("parse identity metadata: %w", err)
	}
	if meta.Persona != expectedPersona {
		return nil, fmt.Errorf("existing identity persona %q does not match requested %q; use --regen-identity to regenerate", meta.Persona, expectedPersona)
	}
	if isLocalhost(meta.Domain) || isLocalhost(meta.Hostname) {
		return nil, fmt.Errorf("existing identity contains forbidden localhost hostname/domain")
	}

	edBytes, err := os.ReadFile(filepath.Join(dir, ed25519KeyFile))
	if err != nil {
		return nil, fmt.Errorf("read ed25519 host key: %w", err)
	}
	edSigner, err := ssh.ParsePrivateKey(edBytes)
	if err != nil {
		return nil, fmt.Errorf("parse ed25519 host key: %w", err)
	}

	rsaBytes, err := os.ReadFile(filepath.Join(dir, rsaKeyFile))
	if err != nil {
		return nil, fmt.Errorf("read rsa host key: %w", err)
	}
	rsaSigner, err := ssh.ParsePrivateKey(rsaBytes)
	if err != nil {
		return nil, fmt.Errorf("parse rsa host key: %w", err)
	}

	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, tlsCertFile), filepath.Join(dir, tlsKeyFile))
	if err != nil {
		return nil, fmt.Errorf("load tls certificate: %w", err)
	}

	return &Identity{
		Persona:          meta.Persona,
		Hostname:         meta.Hostname,
		Domain:           meta.Domain,
		Uname:            meta.Uname,
		SSHServerVersion: meta.SSHServerVersion,
		NginxVersion:     meta.NginxVersion,
		BootTime:         meta.BootTime,
		VFSProfile:       meta.VFSProfile,
		SSHSigners:       []ssh.Signer{edSigner, rsaSigner},
		TLSCert:          cert,
	}, nil
}

func generateAndSave(dir, personaName string) (*Identity, error) {
	p, err := resolvePersona(personaName)
	if err != nil {
		return nil, err
	}

	prefix, err := pickRandom(p.HostnamePrefixes)
	if err != nil {
		return nil, fmt.Errorf("pick hostname prefix: %w", err)
	}
	suffixBytes := make([]byte, 2)
	if _, err := rand.Read(suffixBytes); err != nil {
		return nil, fmt.Errorf("generate hostname suffix: %w", err)
	}
	hostname := fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(suffixBytes))

	domain, err := pickRandom(p.Domains)
	if err != nil {
		return nil, fmt.Errorf("pick domain: %w", err)
	}
	if isLocalhost(domain) {
		return nil, fmt.Errorf("persona %q contains forbidden localhost domain", personaName)
	}

	uname := replaceUnameNodename(p.Uname, hostname)
	bootTime, err := randomBootTime()
	if err != nil {
		return nil, fmt.Errorf("generate boot time: %w", err)
	}

	edSigner, edPEM, err := generateSSHKeyED25519()
	if err != nil {
		return nil, err
	}
	rsaSigner, rsaPEM, err := generateSSHKeyRSA()
	if err != nil {
		return nil, err
	}

	fqdn := hostname + "." + domain
	tlsCert, certPEM, keyPEM, err := generateTLSCert(fqdn, hostname, bootTime)
	if err != nil {
		return nil, err
	}

	meta := metadata{
		Persona:          personaName,
		Hostname:         hostname,
		Domain:           domain,
		Uname:            uname,
		SSHServerVersion: p.SSHServerVersion,
		NginxVersion:     p.NginxVersion,
		BootTime:         bootTime,
		VFSProfile:       p.VFSProfile,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal identity metadata: %w", err)
	}
	metaBytes = append(metaBytes, '\n')

	files := []struct {
		name string
		data []byte
		perm os.FileMode
	}{
		{ed25519KeyFile, edPEM, 0o600},
		{rsaKeyFile, rsaPEM, 0o600},
		{tlsKeyFile, keyPEM, 0o600},
		{tlsCertFile, certPEM, 0o644},
		{identityFileName, metaBytes, 0o644},
	}
	for _, f := range files {
		full := filepath.Join(dir, f.name)
		_ = os.Chmod(full, 0o600)
		if err := os.WriteFile(full, f.data, f.perm); err != nil {
			return nil, fmt.Errorf("write %s: %w", f.name, err)
		}
		_ = os.Chmod(full, f.perm)
	}

	return &Identity{
		Persona:          meta.Persona,
		Hostname:         meta.Hostname,
		Domain:           meta.Domain,
		Uname:            meta.Uname,
		SSHServerVersion: meta.SSHServerVersion,
		NginxVersion:     meta.NginxVersion,
		BootTime:         meta.BootTime,
		VFSProfile:       meta.VFSProfile,
		SSHSigners:       []ssh.Signer{edSigner, rsaSigner},
		TLSCert:          tlsCert,
	}, nil
}

func resolvePersona(personaName string) (*personas.Persona, error) {
	if personaName == "custom" {
		return &personas.Persona{
			Name:             "custom",
			OSName:           "Ubuntu 22.04.4 LTS",
			Uname:            "Linux srv-node-01 6.5.0-28-generic #29~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux",
			SSHServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
			NginxVersion:     "nginx/1.24.0 (Ubuntu)",
			VFSProfile:       "linux",
			HostnamePrefixes: []string{"srv-node", "app-host", "cloud-vm"},
			Domains:          []string{"internal.corpnet.io", "prod.svc-mesh.net"},
		}, nil
	}
	p, err := personas.Load(personaName)
	if err != nil {
		return nil, fmt.Errorf("load persona for identity: %w", err)
	}
	return p, nil
}

func generateSSHKeyED25519() (ssh.Signer, []byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, nil, fmt.Errorf("marshal ed25519 openssh key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(pemBlock)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create ed25519 signer: %w", err)
	}
	return signer, pemBytes, nil
}

func generateSSHKeyRSA() (ssh.Signer, []byte, error) {
	priv, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if err != nil {
		return nil, nil, fmt.Errorf("generate rsa key: %w", err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, nil, fmt.Errorf("marshal rsa openssh key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(pemBlock)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create rsa signer: %w", err)
	}
	return signer, pemBytes, nil
}

func generateTLSCert(fqdn, hostname string, bootTime time.Time) (tls.Certificate, []byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("generate ecdsa key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("generate cert serial: %w", err)
	}
	now := time.Now().UTC()
	notBefore := bootTime
	if notBefore.After(now) {
		notBefore = now.Add(-24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: fqdn,
		},
		DNSNames:              []string{fqdn, hostname},
		NotBefore:             notBefore,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("create self-signed certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("marshal ecdsa private key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("parse generated tls keypair: %w", err)
	}
	return cert, certPEM, keyPEM, nil
}

func randomBootTime() (time.Time, error) {
	// Realistic uptime between 14 days and 180 days ago.
	const minHours = 14 * 24
	const spanHours = (180 - 14) * 24
	hBig, err := rand.Int(rand.Reader, big.NewInt(spanHours))
	if err != nil {
		return time.Time{}, err
	}
	sBig, err := rand.Int(rand.Reader, big.NewInt(3600))
	if err != nil {
		return time.Time{}, err
	}
	age := time.Duration(minHours+hBig.Int64())*time.Hour + time.Duration(sBig.Int64())*time.Second
	return time.Now().UTC().Add(-age).Truncate(time.Second), nil
}

func replaceUnameNodename(uname, hostname string) string {
	fields := strings.Fields(uname)
	if len(fields) >= 2 {
		fields[1] = hostname
		return strings.Join(fields, " ")
	}
	return uname
}

func pickRandom(items []string) (string, error) {
	if len(items) == 0 {
		return "", fmt.Errorf("empty candidate list")
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(items))))
	if err != nil {
		return "", err
	}
	return items[n.Int64()], nil
}

func isLocalhost(s string) bool {
	sl := strings.ToLower(strings.TrimSpace(s))
	return sl == "localhost" || strings.HasSuffix(sl, ".localhost")
}
