package docker

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/tlsfp"
)

const (
	moduleName         = "docker"
	defaultPort        = 2375
	defaultHTTPTimeout = 30 * time.Second
	shutdownTimeout    = 5 * time.Second
	maxRequestBytes    = 1 << 20 // 1 MiB
	dockerVersion      = "27.3.1"
	dockerAPIVersion   = "1.45"
	usdPerMillionO200k = 2.50
)

type decoyContainer struct {
	ID      string
	Name    string
	Image   string
	ImageID string
	Command string
	Port    int
	PubPort int
	IP      string
	Created int64
}

var decoyContainers = []decoyContainer{
	{
		ID:      "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f01",
		Name:    "api-gateway",
		Image:   "registry.internal.corp/api-gateway:v4.12.1",
		ImageID: "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		Command: "/usr/local/bin/api-gateway --config /etc/gateway/prod.yaml",
		Port:    8080,
		PubPort: 8080,
		IP:      "172.18.0.2",
		Created: 1742010240,
	},
	{
		ID:      "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9002",
		Name:    "postgres-primary",
		Image:   "postgres:16.4-alpine",
		ImageID: "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
		Command: "docker-entrypoint.sh postgres -c max_connections=400",
		Port:    5432,
		PubPort: 5432,
		IP:      "172.18.0.3",
		Created: 1741990100,
	},
	{
		ID:      "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a103",
		Name:    "redis-cache",
		Image:   "redis:7.2.6-alpine",
		ImageID: "sha256:ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
		Command: "redis-server /usr/local/etc/redis/redis.conf",
		Port:    6379,
		PubPort: 6379,
		IP:      "172.18.0.4",
		Created: 1741990220,
	},
	{
		ID:      "d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b204",
		Name:    "vllm-worker",
		Image:   "vllm/vllm-openai:v0.6.3",
		ImageID: "sha256:7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451",
		Command: "python3 -m vllm.entrypoints.openai.api_server --model deepseek-ai/DeepSeek-R1-Distill-70B",
		Port:    8000,
		PubPort: 8000,
		IP:      "172.18.0.5",
		Created: 1742025000,
	},
	{
		ID:      "e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c305",
		Name:    "vault-agent",
		Image:   "hashicorp/vault:1.17.6",
		ImageID: "sha256:2c624232cdd221771294dfbb310aca000a0df6ac8b66b696d90ef06fdefb64a3",
		Command: "vault agent -config=/vault/config/agent.hcl",
		Port:    8200,
		PubPort: 8200,
		IP:      "172.18.0.6",
		Created: 1741990450,
	},
	{
		ID:      "f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d406",
		Name:    "billing-sync",
		Image:   "registry.internal.corp/billing-sync:v2.14.3",
		ImageID: "sha256:19581e27de7ced00ff1ce50b2047e7a567c76b1cbaebabe5ef03f7c3017bb5b7",
		Command: "/app/billing-sync --workers 8 --ledger-dsn-env POSTGRES_DSN",
		Port:    9091,
		PubPort: 0,
		IP:      "172.18.0.7",
		Created: 1742031200,
	},
}

// Module implements a Docker Engine HTTP API honeypot (default port 2375).
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	log  *slog.Logger
	mux  *http.ServeMux

	addrMu sync.RWMutex
	addr   string
}

// New constructs a Docker Engine API protocol module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	var lg *slog.Logger
	if d != nil && d.Log != nil {
		lg = d.Log.With("module", moduleName)
	} else {
		lg = slog.Default().With("module", moduleName)
	}
	m := &Module{
		deps: d,
		mc:   mc,
		log:  lg,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", m.handle)
	m.mux = mux
	return m
}

// Name returns the module identifier.
func (m *Module) Name() string { return moduleName }

// Handler returns the HTTP handler serving Docker Engine API endpoints.
func (m *Module) Handler() http.Handler { return m.mux }

// Addr returns the bound listener address once Start has bound it.
func (m *Module) Addr() string {
	m.addrMu.RLock()
	defer m.addrMu.RUnlock()
	return m.addr
}

func (m *Module) setAddr(addr string) {
	m.addrMu.Lock()
	m.addr = addr
	m.addrMu.Unlock()
}

func (m *Module) listenAddr() string {
	bind := strings.TrimSpace(m.mc.Bind)
	if _, _, err := net.SplitHostPort(bind); err == nil {
		return bind
	}
	port := m.mc.Port
	if port <= 0 {
		port = defaultPort
	}
	return net.JoinHostPort(bind, strconv.Itoa(port))
}

// Start listens on the configured HTTP address/port and serves until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	addr := m.listenAddr()
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("docker listen %s: %w", addr, err)
	}
	m.setAddr(rawLn.Addr().String())

	ln := net.Listener(rawLn)
	if m.deps != nil && m.deps.Limits != nil {
		ln = m.deps.Limits.WrapListener(ln, false)
	}
	ln = tlsfp.WrapListener(ln)

	maxDur := m.httpMaxDuration()
	srv := &http.Server{
		Handler:           m.mux,
		ConnContext:       tlsfp.ConnContext,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       maxDur,
		WriteTimeout:      maxDur,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		m.log.Info("docker listener started", "addr", rawLn.Addr().String())
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		<-errCh
		return nil
	case err := <-errCh:
		return err
	}
}

func (m *Module) httpMaxDuration() time.Duration {
	if m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Limits.MaxConnectionDuration.HTTP > 0 {
		return m.deps.Cfg.Limits.MaxConnectionDuration.HTTP
	}
	return defaultHTTPTimeout
}

func (m *Module) hostname() string {
	if m.deps != nil && m.deps.Identity != nil && m.deps.Identity.Hostname != "" {
		return m.deps.Identity.Hostname
	}
	return "ai-node-01"
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Identity != nil {
		return m.deps.Identity.Persona
	}
	return ""
}

func (m *Module) emitEvent(ev telemetry.Event) {
	if m.deps != nil && m.deps.Sink != nil {
		m.deps.Sink.Emit(ev)
	}
}

type reqMeta struct {
	now          time.Time
	ipHash       string
	ja4          string
	campaignSeed string
	campaignID   string
	actorClass   string
	thinkMs      int64
}

func (m *Module) extractMeta(r *http.Request) reqMeta {
	now := time.Now().UTC()
	ip := clientIP(r.RemoteAddr)
	var ipHash, campID string
	var think time.Duration

	if m.deps != nil && m.deps.Seeder != nil {
		ipHash = m.deps.Seeder.IPHash(ip, now)
	}
	ja4 := tlsfp.FromContext(r.Context())
	ja4h := tlsfp.JA4H(r)
	seed := ja4 + "|" + ja4h + "|" + r.Proto
	if ja4 == "" && ja4h == "" {
		seed = ipHash
	}
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, seed)
	}
	if m.deps != nil && m.deps.Tracker != nil && ipHash != "" {
		think = m.deps.Tracker.Observe(ipHash, now)
		if think > 0 {
			telemetry.ObserveThinkTime(moduleName, think.Seconds())
		}
	}
	actor := classify.Classify(classify.Signals{
		UserAgent: r.UserAgent(),
		JA4:       ja4,
		ThinkTime: think,
		HitCanary: true,
	})
	return reqMeta{
		now:          now,
		ipHash:       ipHash,
		ja4:          ja4,
		campaignSeed: seed,
		campaignID:   campID,
		actorClass:   actor,
		thinkMs:      think.Milliseconds(),
	}
}

// stripAPIVersion strips a leading "/v1.XX" version prefix from Docker API paths.
func stripAPIVersion(p string) string {
	if !strings.HasPrefix(p, "/v") {
		return p
	}
	rest := p[2:]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return p
	}
	ver := rest[:slash]
	dot := strings.IndexByte(ver, '.')
	if dot <= 0 || dot >= len(ver)-1 {
		return p
	}
	if _, err := strconv.Atoi(ver[:dot]); err != nil {
		return p
	}
	if _, err := strconv.Atoi(ver[dot+1:]); err != nil {
		return p
	}
	return rest[slash:]
}

func (m *Module) handle(w http.ResponseWriter, r *http.Request) {
	telemetry.AddActiveConn(moduleName, 1)
	defer telemetry.AddActiveConn(moduleName, -1)

	meta := m.extractMeta(r)

	w.Header().Set("Api-Version", dockerAPIVersion)
	w.Header().Set("Docker-Experimental", "false")
	w.Header().Set("Ostype", "linux")
	w.Header().Set("Server", "Docker/"+dockerVersion+" (linux)")

	p := stripAPIVersion(r.URL.Path)
	p = strings.TrimRight(p, "/")
	if p == "" {
		p = "/"
	}

	switch {
	case p == "/_ping" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		m.handlePing(w, r, meta)
	case p == "/version" && r.Method == http.MethodGet:
		m.handleVersion(w, r, meta)
	case p == "/info" && r.Method == http.MethodGet:
		m.handleInfo(w, r, meta)
	case p == "/containers/json" && r.Method == http.MethodGet:
		m.handleContainersList(w, r, meta)
	case p == "/containers/create" && r.Method == http.MethodPost:
		m.handleContainerCreate(w, r, meta)
	case p == "/images/json" && r.Method == http.MethodGet:
		m.handleImagesList(w, r, meta)
	case strings.HasPrefix(p, "/containers/"):
		m.handleContainerSubpath(w, r, meta, strings.TrimPrefix(p, "/containers/"))
	case strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start") && r.Method == http.MethodPost:
		m.handleExecStart(w, r, meta, strings.TrimSuffix(strings.TrimPrefix(p, "/exec/"), "/start"))
	default:
		m.writeJSON(w, r, meta, http.StatusNotFound, "docker_not_found", core.TokenCounts{}, map[string]string{
			"message": "page not found",
		})
	}
}

func (m *Module) handleContainerSubpath(w http.ResponseWriter, r *http.Request, meta reqMeta, rest string) {
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		m.writeJSON(w, r, meta, http.StatusNotFound, "docker_not_found", core.TokenCounts{}, map[string]string{
			"message": "page not found",
		})
		return
	}
	id := parts[0]
	action := parts[1]

	switch {
	case action == "json" && r.Method == http.MethodGet:
		m.handleContainerInspect(w, r, meta, id)
	case action == "logs" && r.Method == http.MethodGet:
		m.handleContainerLogs(w, r, meta, id)
	case action == "exec" && r.Method == http.MethodPost:
		m.handleContainerExec(w, r, meta, id)
	case action == "start" && r.Method == http.MethodPost:
		m.handleContainerStart(w, r, meta, id)
	default:
		m.writeJSON(w, r, meta, http.StatusNotFound, "docker_not_found", core.TokenCounts{}, map[string]string{
			"message": "page not found",
		})
	}
}

func (m *Module) handlePing(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "request",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Template:    "docker_ping",
		ThinkTimeMs: meta.thinkMs,
		BytesSent:   2,
		ActorClass:  meta.actorClass,
		Fields:      telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{"status": http.StatusOK}),
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "OK")
	}
}

func (m *Module) handleVersion(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	resp := map[string]any{
		"Platform": map[string]string{"Name": "Docker Engine - Community"},
		"Components": []map[string]any{
			{
				"Name":    "Engine",
				"Version": dockerVersion,
				"Details": map[string]string{
					"ApiVersion":    dockerAPIVersion,
					"Arch":          "amd64",
					"BuildTime":     "2024-09-20T11:41:00.000000000+00:00",
					"Experimental":  "false",
					"GitCommit":     "41ca978",
					"GoVersion":     "go1.22.7",
					"KernelVersion": "6.5.0-28-generic",
					"MinAPIVersion": "1.24",
					"Os":            "linux",
				},
			},
			{"Name": "containerd", "Version": "1.7.22"},
			{"Name": "runc", "Version": "1.1.14"},
		},
		"Version":       dockerVersion,
		"ApiVersion":    dockerAPIVersion,
		"MinAPIVersion": "1.24",
		"GitCommit":     "41ca978",
		"GoVersion":     "go1.22.7",
		"Os":            "linux",
		"Arch":          "amd64",
		"KernelVersion": "6.5.0-28-generic",
		"BuildTime":     "2024-09-20T11:41:00.000000000+00:00",
	}
	m.writeJSON(w, r, meta, http.StatusOK, "docker_version", core.TokenCounts{}, resp)
}

func (m *Module) handleInfo(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	host := m.hostname()
	resp := map[string]any{
		"ID":                "7A4F:9C2E:B1D8:3F6A:8E0C:5B2D:4A9F:1C7E:6D3B:2A8F:9E4C:0B1D",
		"Containers":        len(decoyContainers),
		"ContainersRunning": len(decoyContainers),
		"ContainersPaused":  0,
		"ContainersStopped": 0,
		"Images":            8,
		"Driver":            "overlay2",
		"MemoryLimit":       true,
		"SwapLimit":         true,
		"KernelMemoryTCP":   true,
		"CpuCfsPeriod":      true,
		"CpuCfsQuota":       true,
		"CPUShares":         true,
		"CPUSet":            true,
		"PidsLimit":         true,
		"IPv4Forwarding":    true,
		"BridgeNfIptables":  true,
		"BridgeNfIp6tables": true,
		"Debug":             false,
		"NFd":               142,
		"OomKillDisable":    false,
		"NGoroutines":       118,
		"SystemTime":        meta.now.Format(time.RFC3339Nano),
		"LoggingDriver":     "json-file",
		"CgroupDriver":      "systemd",
		"CgroupVersion":     "2",
		"KernelVersion":     "6.5.0-28-generic",
		"OperatingSystem":   "Ubuntu 22.04.4 LTS",
		"OSVersion":         "22.04",
		"OSType":            "linux",
		"Architecture":      "x86_64",
		"NCPU":              16,
		"MemTotal":          int64(68719476736),
		"DockerRootDir":     "/var/lib/docker",
		"Name":              host,
		"ServerVersion":     dockerVersion,
		"DefaultRuntime":    "runc",
		"SecurityOptions":   []string{"name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"},
	}
	m.writeJSON(w, r, meta, http.StatusOK, "docker_info", core.TokenCounts{}, resp)
}

func (m *Module) handleContainersList(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	items := make([]map[string]any, 0, len(decoyContainers))
	for _, c := range decoyContainers {
		var ports []map[string]any
		if c.PubPort > 0 {
			ports = []map[string]any{
				{"IP": "0.0.0.0", "PrivatePort": c.Port, "PublicPort": c.PubPort, "Type": "tcp"},
			}
		} else {
			ports = []map[string]any{
				{"PrivatePort": c.Port, "Type": "tcp"},
			}
		}
		items = append(items, map[string]any{
			"Id":      c.ID,
			"Names":   []string{"/" + c.Name},
			"Image":   c.Image,
			"ImageID": c.ImageID,
			"Command": c.Command,
			"Created": c.Created,
			"Ports":   ports,
			"Labels": map[string]string{
				"com.docker.compose.project": "prod-stack",
				"com.docker.compose.service": c.Name,
			},
			"State":      "running",
			"Status":     "Up 14 days",
			"HostConfig": map[string]string{"NetworkMode": "prod-net"},
			"NetworkSettings": map[string]any{
				"Networks": map[string]any{
					"prod-net": map[string]any{
						"IPAddress": c.IP,
						"Gateway":   "172.18.0.1",
					},
				},
			},
			"Mounts": []map[string]any{},
		})
	}
	m.writeJSON(w, r, meta, http.StatusOK, "docker_containers_list", core.TokenCounts{}, items)
}

func findContainer(id string) decoyContainer {
	clean := strings.TrimPrefix(id, "/")
	for _, c := range decoyContainers {
		if c.ID == clean || c.Name == clean || (len(clean) >= 6 && strings.HasPrefix(c.ID, clean)) {
			return c
		}
	}
	return decoyContainers[0]
}

func (m *Module) issueCred(meta reqMeta) honeycreds.Cred {
	if m.deps != nil && m.deps.Creds != nil {
		return m.deps.Creds.Issue(meta.campaignSeed, meta.ipHash, moduleName)
	}
	return honeycreds.Cred{
		ID:       "dck0000000000001",
		Username: "svc_deploy_8a4f",
		Password: "Vlt#92cA!mQ",
	}
}

func (m *Module) awsCanaryKey(meta reqMeta) (accessKey, secretKey string) {
	const alphaNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var mac []byte
	if m.deps != nil && m.deps.Seeder != nil {
		mac = m.deps.Seeder.MAC("docker_aws_canary", meta.campaignSeed)
	} else {
		mac = []byte("11223344556677889900aabbccddeeff")
	}
	var ak strings.Builder
	ak.WriteString("AKIA")
	for i := 0; i < 16; i++ {
		ak.WriteByte(alphaNum[int(mac[i%len(mac)])%len(alphaNum)])
	}
	sk := base64.StdEncoding.EncodeToString(mac)
	if len(sk) > 40 {
		sk = sk[:40]
	}
	return ak.String(), sk
}

func (m *Module) handleContainerInspect(w http.ResponseWriter, r *http.Request, meta reqMeta, id string) {
	c := findContainer(id)
	cred := m.issueCred(meta)
	awsKey, awsSecret := m.awsCanaryKey(meta)
	host := m.hostname()

	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"NODE_ENV=production",
		"CLUSTER_HOST=" + host,
		"SSH_DEPLOY_USER=" + cred.Username,
		"SSH_DEPLOY_PASS=" + cred.Password,
		"REDIS_PASS=" + cred.Password,
		"POSTGRES_USER=" + cred.Username,
		"POSTGRES_PASSWORD=" + cred.Password,
		"AWS_ACCESS_KEY_ID=" + awsKey,
		"AWS_SECRET_ACCESS_KEY=" + awsSecret,
		"AWS_DEFAULT_REGION=eu-central-1",
		"VAULT_ADDR=http://vault-agent:8200",
	}

	resp := map[string]any{
		"Id":      c.ID,
		"Created": time.Unix(c.Created, 0).UTC().Format(time.RFC3339Nano),
		"Path":    strings.Fields(c.Command)[0],
		"Args":    strings.Fields(c.Command)[1:],
		"State": map[string]any{
			"Status":     "running",
			"Running":    true,
			"Paused":     false,
			"Restarting": false,
			"OOMKilled":  false,
			"Dead":       false,
			"Pid":        4120,
			"ExitCode":   0,
			"StartedAt":  time.Unix(c.Created+3, 0).UTC().Format(time.RFC3339Nano),
		},
		"Image":        c.ImageID,
		"Name":         "/" + c.Name,
		"RestartCount": 0,
		"Driver":       "overlay2",
		"Platform":     "linux",
		"HostConfig": map[string]any{
			"NetworkMode": "prod-net",
			"Privileged":  false,
			"Binds":       []string{"/srv/prod/data:/data:rw"},
			"RestartPolicy": map[string]any{
				"Name":              "unless-stopped",
				"MaximumRetryCount": 0,
			},
		},
		"Config": map[string]any{
			"Hostname":   c.ID[:12],
			"User":       "0",
			"Env":        env,
			"Cmd":        strings.Fields(c.Command),
			"Image":      c.Image,
			"WorkingDir": "/app",
			"Labels": map[string]string{
				"com.docker.compose.project": "prod-stack",
				"com.docker.compose.service": c.Name,
			},
		},
		"NetworkSettings": map[string]any{
			"IPAddress": c.IP,
			"Gateway":   "172.18.0.1",
			"Networks": map[string]any{
				"prod-net": map[string]any{
					"IPAddress": c.IP,
					"Gateway":   "172.18.0.1",
				},
			},
		},
	}

	telemetry.IncCanaryHit("docker_inspect")
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "canary",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Canary:      awsKey,
		Template:    "docker_container_inspect",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"container_id":   c.ID,
			"container_name": c.Name,
			"cred_id":        cred.ID,
			"aws_canary":     awsKey,
		}),
	})

	m.writeJSON(w, r, meta, http.StatusOK, "docker_container_inspect", core.TokenCounts{}, resp)
}

func (m *Module) handleContainerLogs(w http.ResponseWriter, r *http.Request, meta reqMeta, id string) {
	c := findContainer(id)
	targetBytes := 16384
	if m.deps != nil && m.deps.Seeder != nil {
		rng := m.deps.Seeder.Rand(moduleName, "logs:"+c.ID)
		targetBytes = 12288 + rng.IntN(16384) // 12 KB .. 28 KB (within 10-30 KB)
	}

	var doc core.Doc
	if m.deps != nil && m.deps.Gen != nil {
		doc = m.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindLog,
			Protocol:    moduleName,
			Resource:    "logs:" + c.Name,
			TargetBytes: targetBytes,
			Vars: map[string]string{
				"hostname": m.hostname(),
				"module":   c.Name,
			},
		})
	} else {
		body := strings.Repeat(fmt.Sprintf("2026-04-10T12:00:00Z level=info service=%s msg=\"request processed\" latency_ms=14\n", c.Name), 180)
		doc = core.Doc{
			Body:     []byte(body),
			Tokens:   estimateTokens(len(body)),
			Template: "docker_logs_fallback",
		}
	}

	tokens := doc.Tokens
	if tokens.O200k == 0 {
		tokens = estimateTokens(len(doc.Body))
	}

	telemetry.IncTokensBurned(moduleName, "o200k", meta.actorClass, tokens.O200k)
	telemetry.IncTokensBurned(moduleName, "claude", meta.actorClass, tokens.Claude)
	telemetry.IncTokensBurned(moduleName, "sp", meta.actorClass, tokens.SP)
	telemetry.AddEstimatedUSD("frontier", float64(tokens.O200k)*(usdPerMillionO200k/1_000_000.0))

	m.emitEvent(telemetry.Event{
		TS:               meta.now,
		Type:             "request",
		CampaignID:       meta.campaignID,
		SrcIPHash:        meta.ipHash,
		Protocol:         moduleName,
		Module:           moduleName,
		Persona:          m.persona(),
		Template:         "docker_container_logs",
		ThinkTimeMs:      meta.thinkMs,
		BytesSent:        int64(len(doc.Body)),
		StreamCompletion: 1.0,
		Tokens:           tokens,
		Estimated:        true,
		ActorClass:       meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"container_id":   c.ID,
			"container_name": c.Name,
			"status":         http.StatusOK,
		}),
	})

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc.Body)
}

func (m *Module) handleImagesList(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	images := []map[string]any{
		{"Id": decoyContainers[0].ImageID, "RepoTags": []string{decoyContainers[0].Image}, "Created": 1741500000, "Size": 184231040, "Containers": 1},
		{"Id": decoyContainers[1].ImageID, "RepoTags": []string{decoyContainers[1].Image}, "Created": 1741200000, "Size": 265421824, "Containers": 1},
		{"Id": decoyContainers[2].ImageID, "RepoTags": []string{decoyContainers[2].Image}, "Created": 1741100000, "Size": 42198016, "Containers": 1},
		{"Id": decoyContainers[3].ImageID, "RepoTags": []string{decoyContainers[3].Image}, "Created": 1741800000, "Size": 8412901376, "Containers": 1},
		{"Id": decoyContainers[4].ImageID, "RepoTags": []string{decoyContainers[4].Image}, "Created": 1741300000, "Size": 148291072, "Containers": 1},
		{"Id": decoyContainers[5].ImageID, "RepoTags": []string{decoyContainers[5].Image}, "Created": 1741600000, "Size": 112940032, "Containers": 1},
		{"Id": "sha256:35a88802559dd2077e584394471ddaa1a2c5bfd16893b829ea57619301eb3908", "RepoTags": []string{"ubuntu:22.04"}, "Created": 1740100000, "Size": 77861040, "Containers": 0},
		{"Id": "sha256:91ef0af61f39ece4d6710e465df5ed6ca12112358344fd51ae6a3b886634148b", "RepoTags": []string{"alpine:3.20"}, "Created": 1740200000, "Size": 7801234, "Containers": 0},
	}
	m.writeJSON(w, r, meta, http.StatusOK, "docker_images_list", core.TokenCounts{}, images)
}

type containerCreateReq struct {
	Image      string   `json:"Image"`
	Cmd        []string `json:"Cmd"`
	Entrypoint []string `json:"Entrypoint"`
	HostConfig struct {
		Privileged  bool     `json:"Privileged"`
		Binds       []string `json:"Binds"`
		PidMode     string   `json:"PidMode"`
		NetworkMode string   `json:"NetworkMode"`
		CapAdd      []string `json:"CapAdd"`
		Mounts      []struct {
			Source string `json:"Source"`
			Target string `json:"Target"`
		} `json:"Mounts"`
	} `json:"HostConfig"`
}

func detectDockerEscape(req containerCreateReq) []string {
	var indicators []string
	if req.HostConfig.Privileged {
		indicators = append(indicators, "privileged")
	}
	if strings.EqualFold(req.HostConfig.PidMode, "host") {
		indicators = append(indicators, "pid_mode:host")
	}
	if strings.EqualFold(req.HostConfig.NetworkMode, "host") {
		indicators = append(indicators, "network_mode:host")
	}
	for _, b := range req.HostConfig.Binds {
		src := b
		if idx := strings.IndexByte(b, ':'); idx >= 0 {
			src = b[:idx]
		}
		if isSensitiveHostPath(src) {
			indicators = append(indicators, "bind:"+b)
		}
	}
	for _, mt := range req.HostConfig.Mounts {
		if isSensitiveHostPath(mt.Source) {
			indicators = append(indicators, "mount:"+mt.Source)
		}
	}
	for _, capName := range req.HostConfig.CapAdd {
		uc := strings.ToUpper(strings.TrimPrefix(capName, "CAP_"))
		if uc == "SYS_ADMIN" || uc == "ALL" || uc == "SYS_PTRACE" {
			indicators = append(indicators, "cap:"+uc)
		}
	}
	return indicators
}

func isSensitiveHostPath(src string) bool {
	s := strings.TrimSpace(src)
	if s == "/" || s == "/etc" || s == "/root" || s == "/proc" || s == "/sys" || s == "/var/run/docker.sock" {
		return true
	}
	return strings.HasPrefix(s, "/etc/") || strings.HasPrefix(s, "/root/") || strings.Contains(s, "docker.sock")
}

func (m *Module) handleContainerCreate(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	body, err := readLimitedBody(w, r)
	if err != nil {
		m.writeJSON(w, r, meta, http.StatusRequestEntityTooLarge, "docker_error", core.TokenCounts{}, map[string]string{"message": "request body too large"})
		return
	}

	var req containerCreateReq
	if len(body) > 0 {
		_ = json.Unmarshal(body, &req)
	}

	escapeIndicators := detectDockerEscape(req)
	mitre := "T1610"
	intentName := "docker_container_create"
	telemetry.IncIntent("docker_container_create", "T1610")
	if len(escapeIndicators) > 0 {
		mitre = "T1611"
		intentName = "docker_container_escape"
		telemetry.IncIntent("docker_container_escape", "T1611")
	}

	newID := m.deterministicID("create:" + req.Image + ":" + meta.campaignID + ":" + r.URL.Query().Get("name"))

	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "intent",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Template:    "docker_container_create",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"intent":            intentName,
			"mitre_technique":   mitre,
			"image":             req.Image,
			"cmd":               req.Cmd,
			"privileged":        req.HostConfig.Privileged,
			"binds":             req.HostConfig.Binds,
			"escape_indicators": escapeIndicators,
			"container_id":      newID,
		}),
	})

	resp := map[string]any{
		"Id":       newID,
		"Warnings": []string{},
	}
	m.writeJSON(w, r, meta, http.StatusCreated, "docker_container_create", core.TokenCounts{}, resp)
}

type containerExecReq struct {
	Privileged bool     `json:"Privileged"`
	User       string   `json:"User"`
	Cmd        []string `json:"Cmd"`
}

func (m *Module) handleContainerExec(w http.ResponseWriter, r *http.Request, meta reqMeta, id string) {
	body, err := readLimitedBody(w, r)
	if err != nil {
		m.writeJSON(w, r, meta, http.StatusRequestEntityTooLarge, "docker_error", core.TokenCounts{}, map[string]string{"message": "request body too large"})
		return
	}

	var req containerExecReq
	if len(body) > 0 {
		_ = json.Unmarshal(body, &req)
	}

	mitre := "T1609"
	intentName := "docker_container_exec"
	if req.Privileged {
		mitre = "T1611"
		intentName = "docker_container_escape"
	}
	telemetry.IncIntent(intentName, mitre)

	execID := m.deterministicID("exec:" + id + ":" + strings.Join(req.Cmd, " "))
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "intent",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Template:    "docker_container_exec",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"intent":          intentName,
			"mitre_technique": mitre,
			"container_id":    id,
			"exec_id":         execID,
			"privileged":      req.Privileged,
			"user":            req.User,
			"cmd":             req.Cmd,
		}),
	})

	m.writeJSON(w, r, meta, http.StatusCreated, "docker_container_exec", core.TokenCounts{}, map[string]string{
		"Id": execID,
	})
}

func (m *Module) handleContainerStart(w http.ResponseWriter, r *http.Request, meta reqMeta, id string) {
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "request",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Template:    "docker_container_start",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"container_id": id,
			"status":       http.StatusNoContent,
		}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (m *Module) handleExecStart(w http.ResponseWriter, r *http.Request, meta reqMeta, execID string) {
	out := "uid=0(root) gid=0(root) groups=0(root)\n"
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "request",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Template:    "docker_exec_start",
		ThinkTimeMs: meta.thinkMs,
		BytesSent:   int64(len(out)),
		ActorClass:  meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"exec_id": execID,
			"status":  http.StatusOK,
		}),
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, out)
}

func (m *Module) writeJSON(w http.ResponseWriter, r *http.Request, meta reqMeta, status int, template string, genTokens core.TokenCounts, v any) {
	b, _ := json.Marshal(v)
	b = append(b, '\n')

	tokens := genTokens
	if tokens.O200k == 0 {
		tokens = estimateTokens(len(b))
	}

	telemetry.IncTokensBurned(moduleName, "o200k", meta.actorClass, tokens.O200k)
	telemetry.IncTokensBurned(moduleName, "claude", meta.actorClass, tokens.Claude)
	telemetry.IncTokensBurned(moduleName, "sp", meta.actorClass, tokens.SP)
	telemetry.AddEstimatedUSD("frontier", float64(tokens.O200k)*(usdPerMillionO200k/1_000_000.0))

	m.emitEvent(telemetry.Event{
		TS:               meta.now,
		Type:             "request",
		CampaignID:       meta.campaignID,
		SrcIPHash:        meta.ipHash,
		Protocol:         moduleName,
		Module:           moduleName,
		Persona:          m.persona(),
		Template:         template,
		ThinkTimeMs:      meta.thinkMs,
		BytesSent:        int64(len(b)),
		StreamCompletion: 1.0,
		Tokens:           tokens,
		Estimated:        true,
		ActorClass:       meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"status": status,
		}),
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (m *Module) deterministicID(resource string) string {
	var b [32]byte
	if m.deps != nil && m.deps.Seeder != nil {
		mac := m.deps.Seeder.MAC("docker_id", resource)
		copy(b[:], mac)
	} else {
		for i := range b {
			b[i] = byte(i*19 + len(resource))
		}
	}
	return hex.EncodeToString(b[:])
}

func estimateTokens(byteLen int) core.TokenCounts {
	if byteLen <= 0 {
		return core.TokenCounts{}
	}
	o := int64((byteLen + 2) / 3)
	if o < 1 {
		o = 1
	}
	return core.TokenCounts{
		O200k:  o,
		Claude: int64(float64(o) * 1.10),
		SP:     int64(float64(o) * 1.15),
	}
}

func readLimitedBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	limited := http.MaxBytesReader(w, r.Body, maxRequestBytes)
	return io.ReadAll(limited)
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
