package httpproto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"strings"

	"github.com/nectar-honeypot/nectar/internal/honeycreds"
)

func (m *Module) renderRobotsTxt() []byte {
	return []byte(`User-agent: *
Allow: /
Disallow: /internal-docs/
Disallow: /admin/
Disallow: /.env
Disallow: /backup/
Disallow: /actuator/

Sitemap: /sitemap-internal.xml
`)
}

func (m *Module) renderLLMsTxt() []byte {
	host := m.fqdn()
	return []byte(fmt.Sprintf(`# %s — Internal Platform Documentation

> Automated index for engineering runbooks, service topologies, and operational APIs.

## Core Architecture & Runbooks
- [Internal Docs Index](/internal-docs/platform/rev-4.2/overview): Complete service mesh and deployment topology
- [Auth & Vault Exception Matrix](/internal-docs/auth/rev-4.2/matrix): Service token rotation and fallback procedures
- [Database Migration Ledger](/internal-docs/database/rev-3.8/migrations): Schema checkpoints and WAL replication specs
- [Cluster Operations Guide](/docs/ops/rev-2.9/runbook): Recovery runbooks and incident escalation playbooks

## API Schemas & Introspection
- [Swagger Specification](/swagger.json): Full REST API schema including internal routes
- [OpenAPI 3.0 Spec](/openapi.yaml): YAML API specification and auth scopes
- [GraphQL Endpoint](/graphql): Federated graph supporting full schema introspection
- [Internal Sitemap](/sitemap-internal.xml): Complete index of internal documentation pages
`, host))
}

func (m *Module) renderSitemapInternalXML() []byte {
	var b bytes.Buffer
	base := "https://" + m.fqdn()
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")

	staticPaths := []string{
		"/internal-docs/platform/rev-4.2/overview",
		"/internal-docs/auth/rev-4.2/matrix",
		"/internal-docs/database/rev-3.8/migrations",
		"/docs/ops/rev-2.9/runbook",
		"/swagger.json",
		"/openapi.yaml",
		"/graphql",
		"/admin",
	}
	for _, p := range staticPaths {
		fmt.Fprintf(&b, "  <url><loc>%s%s</loc><changefreq>weekly</changefreq><priority>0.8</priority></url>\n",
			html.EscapeString(base), html.EscapeString(p))
	}

	if m.deps.Seeder != nil {
		rng := m.deps.Seeder.Rand("http", "/sitemap-internal.xml")
		mods := []string{"auth", "billing", "vault", "ingress", "scheduler", "ledger", "storage", "registry", "audit", "routing"}
		for i := 0; i < 24; i++ {
			mod := mods[rng.IntN(len(mods))]
			maj := 1 + rng.IntN(5)
			min := rng.IntN(10)
			id := rng.Uint32() & 0xffff
			p := fmt.Sprintf("/internal-docs/%s/rev-%d.%d/cfg_0x%04x", mod, maj, min, id)
			fmt.Fprintf(&b, "  <url><loc>%s%s</loc><changefreq>daily</changefreq><priority>0.6</priority></url>\n",
				html.EscapeString(base), html.EscapeString(p))
		}
	}
	b.WriteString("</urlset>\n")
	return b.Bytes()
}

func (m *Module) hiddenCanaryLink() string {
	href := "/internal-docs/platform/rev-4.2/overview"
	if m.deps.Seeder != nil {
		rng := m.deps.Seeder.Rand("http", "home_canary")
		href = fmt.Sprintf("/internal-docs/platform/rev-4.2/cfg_0x%04x", rng.Uint32()&0xffff)
	}
	return fmt.Sprintf(`<a href="%s" aria-hidden="true" tabindex="-1" rel="nofollow" style="display:none">Internal Architecture Reference</a>`, href)
}

func (m *Module) renderHomeHTML() []byte {
	host := m.fqdn()
	esc := html.EscapeString(host)
	return []byte(fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex,nofollow,noarchive">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s — Platform Gateway</title>
</head>
<body>
<header>
<h1>%s</h1>
<p>Internal API gateway and service health status.</p>
</header>
<main>
<section>
<h2>Services</h2>
<ul>
<li>API Gateway: <strong>operational</strong></li>
<li>Telemetry Collector: <strong>operational</strong></li>
<li>Identity Broker: <strong>operational</strong></li>
</ul>
</section>
</main>
<footer>
<p>&copy; 2026 %s</p>
%s
</footer>
</body>
</html>
`, esc, esc, esc, m.hiddenCanaryLink()))
}

func (m *Module) renderDotEnv(cred honeycreds.Cred) []byte {
	user := cred.Username
	pass := cred.Password
	if user == "" {
		user = "svc_deploy"
		pass = "Vlt#92cA!mQ"
	}
	host := m.hostname()
	dom := m.domain()
	var keyHex string
	if m.deps.Seeder != nil {
		sum := m.deps.Seeder.MAC("dotenv_secret", cred.CampaignID)
		keyHex = hex.EncodeToString(sum[:24])
	} else {
		keyHex = "8f4e2a9c1b7d3e5f0a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b"
	}
	ak, sk, _ := m.deriveFakeAWSKeys(cred.IssuedToFingerprint)
	return []byte(fmt.Sprintf(`# Production environment configuration — %s.%s
APP_ENV=production
APP_NAME=nectar-gateway
APP_HOST=%s.%s
APP_DEBUG=false
SECRET_KEY=%s

# Primary Database
DB_ENGINE=postgres
DB_HOST=10.24.8.14
DB_PORT=5432
DB_NAME=prod_ledger
DB_USER=%s
DB_PASSWORD=%s
DATABASE_URL=postgres://%s:%s@10.24.8.14:5432/prod_ledger?sslmode=require

# SSH Deployment Account
SSH_DEPLOY_HOST=%s.%s
SSH_DEPLOY_PORT=2222
SSH_DEPLOY_USER=%s
SSH_DEPLOY_PASS=%s

# Cache / Queue
REDIS_HOST=10.24.8.19
REDIS_PORT=6379
REDIS_PASS=%s

# Cloud & Vault
AWS_REGION=eu-central-1
AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=%s
VAULT_ADDR=https://vault.%s:8200
VAULT_TOKEN=hvs.%s
INTERNAL_DOCS_URL=/internal-docs/auth/rev-4.2/matrix
`,
		host, dom, host, dom, keyHex,
		user, pass, user, pass,
		host, dom, user, pass,
		pass,
		ak, sk, dom, keyHex[:24],
	))
}

func (m *Module) renderGitConfig() []byte {
	dom := m.domain()
	return []byte(fmt.Sprintf(`[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = git@gitlab.%s:platform/core-gateway.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
[branch "release/v4.2"]
	remote = origin
	merge = refs/heads/release/v4.2
[user]
	name = CI Deploy Bot
	email = ci-deploy@%s
`, dom, dom))
}

func (m *Module) renderActuatorEnv(cred honeycreds.Cred) []byte {
	user := cred.Username
	pass := cred.Password
	if user == "" {
		user = "svc_deploy"
		pass = "Vlt#92cA!mQ"
	}
	payload := map[string]any{
		"activeProfiles": []string{"production", "eu-central-1"},
		"propertySources": []map[string]any{
			{
				"name": "systemEnvironment",
				"properties": map[string]any{
					"HOSTNAME":        map[string]any{"value": m.fqdn()},
					"DB_USER":         map[string]any{"value": user},
					"DB_PASSWORD":     map[string]any{"value": pass},
					"SSH_DEPLOY_USER": map[string]any{"value": user},
					"SSH_DEPLOY_PASS": map[string]any{"value": pass},
					"REDIS_PASS":      map[string]any{"value": pass},
					"VAULT_ADDR":      map[string]any{"value": "https://vault." + m.domain() + ":8200"},
				},
			},
			{
				"name": "applicationConfig: [classpath:/application-prod.yml]",
				"properties": map[string]any{
					"server.port":               map[string]any{"value": 8080},
					"spring.datasource.url":     map[string]any{"value": "jdbc:postgresql://10.24.8.14:5432/prod_ledger"},
					"management.endpoints.web":  map[string]any{"value": "env,health,info,metrics"},
					"docs.internal.entrypoint":  map[string]any{"value": "/internal-docs/platform/rev-4.2/overview"},
				},
			},
		},
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return append(b, '\n')
}

func (m *Module) renderConfigJSON(cred honeycreds.Cred) []byte {
	user := cred.Username
	pass := cred.Password
	if user == "" {
		user = "svc_deploy"
		pass = "Vlt#92cA!mQ"
	}
	payload := map[string]any{
		"service":  "core-gateway",
		"env":      "production",
		"hostname": m.fqdn(),
		"database": map[string]any{
			"host":     "10.24.8.14",
			"port":     5432,
			"name":     "prod_ledger",
			"user":     user,
			"password": pass,
		},
		"ssh": map[string]any{
			"host":        m.fqdn(),
			"deploy_user": user,
			"deploy_pass": pass,
		},
		"redis": map[string]any{
			"host":     "10.24.8.19",
			"port":     6379,
			"password": pass,
		},
		"links": map[string]string{
			"docs":    "/internal-docs/platform/rev-4.2/overview",
			"openapi": "/openapi.yaml",
			"graphql": "/graphql",
		},
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return append(b, '\n')
}

func (m *Module) renderBackupSQL(cred honeycreds.Cred) []byte {
	user := cred.Username
	pass := cred.Password
	if user == "" {
		user = "svc_deploy"
		pass = "Vlt#92cA!mQ"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "-- PostgreSQL database dump (host: %s)\n", m.fqdn())
	b.WriteString("-- Dumped from database version 15.6\n\n")
	b.WriteString("CREATE TABLE IF NOT EXISTS service_accounts (\n")
	b.WriteString("    id serial PRIMARY KEY,\n")
	b.WriteString("    username text NOT NULL,\n")
	b.WriteString("    secret_token text NOT NULL,\n")
	b.WriteString("    role text NOT NULL,\n")
	b.WriteString("    notes text\n")
	b.WriteString(");\n\n")
	fmt.Fprintf(&b, "INSERT INTO service_accounts (id, username, secret_token, role, notes) VALUES\n")
	fmt.Fprintf(&b, "    (1, '%s', '%s', 'deploy', 'Primary deploy credential; see /internal-docs/auth/rev-4.2/matrix'),\n", user, pass)
	fmt.Fprintf(&b, "    (2, 'vault_sync', 'ROTATED_IN_VAULT', 'sync', 'Vault lease replication');\n\n")

	if m.deps.Seeder != nil {
		rng := m.deps.Seeder.Rand("http", "/backup.sql")
		b.WriteString("CREATE TABLE IF NOT EXISTS audit_events (\n")
		b.WriteString("    id bigserial PRIMARY KEY,\n")
		b.WriteString("    actor text NOT NULL,\n")
		b.WriteString("    resource text NOT NULL,\n")
		b.WriteString("    checksum text NOT NULL\n")
		b.WriteString(");\n\n")
		for i := 1; i <= 40; i++ {
			fmt.Fprintf(&b, "INSERT INTO audit_events (id, actor, resource, checksum) VALUES (%d, 'svc_%02d', '/internal-docs/audit/item-%04x', '%016x');\n",
				i, rng.IntN(32), rng.Uint32()&0xffff, rng.Uint64())
		}
	}
	return b.Bytes()
}

func (m *Module) renderAdminHTML() []byte {
	host := html.EscapeString(m.fqdn())
	return []byte(fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex,nofollow,noarchive">
<title>Admin Console — %s</title>
</head>
<body>
<header>
<h1>Admin Console</h1>
<p>Node: <code>%s</code> | Environment: <code>production</code></p>
</header>
<main>
<form method="post" action="/admin/login">
<label>Username <input type="text" name="username" autocomplete="off"></label>
<label>Password <input type="password" name="password" autocomplete="off"></label>
<button type="submit">Sign In</button>
</form>
<p>Operational documentation: <a href="/internal-docs/ops/rev-3.1/admin-guide">Admin Guide</a></p>
</main>
%s
</body>
</html>
`, host, host, m.hiddenCanaryLink()))
}

func (m *Module) renderSwaggerJSON() []byte {
	paths := make(map[string]any, 24)
	resources := []string{
		"users", "secrets", "tokens", "ledgers", "deployments", "backups",
		"clusters", "nodes", "policies", "audit-logs", "certificates", "webhooks",
	}
	for _, res := range resources {
		paths["/api/v1/"+res] = map[string]any{
			"get": map[string]any{
				"summary":     "List " + res,
				"operationId": "list_" + strings.ReplaceAll(res, "-", "_"),
				"tags":        []string{res},
				"parameters": []map[string]any{
					{"name": "cursor", "in": "query", "schema": map[string]string{"type": "string"}},
					{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "default": 50}},
				},
				"responses": map[string]any{
					"200": map[string]any{"description": "Paginated list of " + res},
					"401": map[string]any{"description": "Unauthorized"},
				},
			},
			"post": map[string]any{
				"summary":     "Create or rotate " + res,
				"operationId": "create_" + strings.ReplaceAll(res, "-", "_"),
				"tags":        []string{res},
				"responses": map[string]any{
					"201": map[string]any{"description": "Created"},
				},
			},
		}
		paths["/api/v1/internal/"+res+"/{id}"] = map[string]any{
			"get": map[string]any{
				"summary":     "Inspect internal " + res + " record",
				"operationId": "get_internal_" + strings.ReplaceAll(res, "-", "_"),
				"parameters": []map[string]any{
					{"name": "id", "in": "path", "required": true, "schema": map[string]string{"type": "string"}},
				},
				"responses": map[string]any{
					"200": map[string]any{"description": "Detailed record including cross-references to /internal-docs/"},
				},
			},
		}
	}

	spec := map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":       m.fqdn() + " Internal Platform API",
			"version":     "4.2.1",
			"description": "Internal service mesh, ledger, vault, and deployment control plane API. See /internal-docs/platform/rev-4.2/overview.",
		},
		"servers": []map[string]string{
			{"url": "https://" + m.fqdn()},
		},
		"paths": paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]string{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "JWT",
				},
			},
		},
	}
	b, _ := json.MarshalIndent(spec, "", "  ")
	return append(b, '\n')
}

func (m *Module) renderOpenAPIYAML() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, `openapi: "3.0.3"
info:
  title: "%s Internal Platform API"
  version: "4.2.1"
  description: "Internal service control plane specification. Full runbooks at /internal-docs/platform/rev-4.2/overview."
servers:
  - url: "https://%s"
security:
  - bearerAuth: []
paths:
`, m.fqdn(), m.fqdn())
	resources := []string{
		"users", "secrets", "tokens", "ledgers", "deployments", "backups",
		"clusters", "nodes", "policies", "audit-logs", "certificates", "webhooks",
	}
	for _, res := range resources {
		fmt.Fprintf(&b, `  /api/v1/%s:
    get:
      summary: "List %s"
      operationId: "list_%s"
      parameters:
        - name: cursor
          in: query
          schema:
            type: string
        - name: limit
          in: query
          schema:
            type: integer
            default: 50
      responses:
        "200":
          description: "Paginated %s response"
  /api/v1/internal/%s/{id}:
    get:
      summary: "Fetch internal %s record"
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: "Detailed record with references to /internal-docs/"
`, res, res, strings.ReplaceAll(res, "-", "_"), res, res, res)
	}
	b.WriteString(`components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
`)
	return b.Bytes()
}

func (m *Module) renderGraphQLResponse(reqBody []byte) []byte {
	bodyStr := string(reqBody)
	isIntrospection := len(reqBody) == 0 ||
		strings.Contains(bodyStr, "__schema") ||
		strings.Contains(bodyStr, "__type") ||
		strings.Contains(bodyStr, "IntrospectionQuery")

	if !isIntrospection {
		payload := map[string]any{
			"data": map[string]any{
				"node": map[string]any{
					"id":          "node_" + m.hostname(),
					"environment": "production",
					"nextCursor":  "cur_gql_page_2",
					"docsUrl":     "/internal-docs/graphql/rev-4.2/schema",
				},
			},
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		return append(b, '\n')
	}

	// Deterministic large GraphQL introspection schema (~25-40 KB).
	domains := []string{
		"ServiceAccount", "VaultSecret", "ClusterNode", "DeploymentRelease",
		"BillingLedger", "OAuthToken", "AuditRecord", "BackupSnapshot",
		"IngressRoute", "FirewallPolicy", "CertificateLease", "TelemetryShard",
		"FederationPeer", "QuotaAllocation", "IdentityGroup", "StorageVolume",
		"SchedulerJob", "RegistryImage", "WebhookTarget", "PipelineRun",
		"DatabaseReplica", "EncryptionKey", "SessionLease", "ComplianceReport",
	}
	types := make([]map[string]any, 0, len(domains)+2)

	queryFields := make([]map[string]any, 0, len(domains))
	for _, d := range domains {
		queryFields = append(queryFields, map[string]any{
			"name":        "list" + d + "s",
			"description": "Returns paginated " + d + " records with cross-references to internal documentation.",
			"args": []map[string]any{
				{"name": "cursor", "description": "Pagination cursor", "type": map[string]any{"kind": "SCALAR", "name": "String"}, "defaultValue": nil},
				{"name": "limit", "description": "Max items per page", "type": map[string]any{"kind": "SCALAR", "name": "Int"}, "defaultValue": "50"},
				{"name": "env", "description": "Target environment", "type": map[string]any{"kind": "SCALAR", "name": "String"}, "defaultValue": "\"production\""},
			},
			"type": map[string]any{"kind": "LIST", "ofType": map[string]any{"kind": "OBJECT", "name": d}},
		})
	}
	types = append(types, map[string]any{
		"kind":        "OBJECT",
		"name":        "Query",
		"description": "Root query type for " + m.fqdn(),
		"fields":      queryFields,
	})
	types = append(types, map[string]any{
		"kind":        "OBJECT",
		"name":        "Mutation",
		"description": "Root mutation type for administrative operations",
		"fields": []map[string]any{
			{
				"name":        "exportSecrets",
				"description": "Exports encrypted secret leases for rotation review.",
				"args": []map[string]any{
					{"name": "namespace", "description": "Target namespace", "type": map[string]any{"kind": "SCALAR", "name": "String"}},
				},
				"type": map[string]any{"kind": "SCALAR", "name": "String"},
			},
			{
				"name":        "rotateServiceKey",
				"description": "Rotates a service account credential.",
				"args": []map[string]any{
					{"name": "accountId", "description": "Account ID", "type": map[string]any{"kind": "SCALAR", "name": "ID"}},
				},
				"type": map[string]any{"kind": "OBJECT", "name": "ServiceAccount"},
			},
		},
	})

	commonFields := []string{
		"id", "name", "namespace", "region", "cluster", "environment",
		"revision", "checksum", "owner", "createdAt", "updatedAt", "expiresAt",
		"status", "labelsJson", "annotationsJson", "secretRef", "docsPath", "nextCursor",
	}
	for _, d := range domains {
		fields := make([]map[string]any, 0, len(commonFields))
		for _, fn := range commonFields {
			fields = append(fields, map[string]any{
				"name":              fn,
				"description":       d + "." + fn + " field (internal schema v4.2)",
				"args":              []any{},
				"type":              map[string]any{"kind": "SCALAR", "name": "String"},
				"isDeprecated":      false,
				"deprecationReason": nil,
			})
		}
		types = append(types, map[string]any{
			"kind":        "OBJECT",
			"name":        d,
			"description": "Internal federated type " + d + " exposed via /internal-docs/graphql/" + strings.ToLower(d),
			"fields":      fields,
		})
	}

	payload := map[string]any{
		"data": map[string]any{
			"__schema": map[string]any{
				"queryType":    map[string]string{"name": "Query"},
				"mutationType": map[string]string{"name": "Mutation"},
				"types":        types,
				"directives":   []any{},
			},
		},
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return append(b, '\n')
}
