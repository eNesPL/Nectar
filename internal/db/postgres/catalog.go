package postgres

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"

	"github.com/nectar-honeypot/nectar/internal/core"
)

const (
	pgServerVersion     = "16.4 (Ubuntu 16.4-1.pgdg24.04+1)"
	pgVersionFullString = "PostgreSQL 16.4 (Ubuntu 16.4-1.pgdg24.04+1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0, 64-bit"
	defaultRowCount     = 32
	maxRowCount         = 100
)

var (
	reSelectFrom = regexp.MustCompile(`(?i)\bfrom\s+(?:(?:"?([a-zA-Z0-9_]+)"?\.)?"?([a-zA-Z0-9_]+)"?)`)
	reLimit      = regexp.MustCompile(`(?i)\blimit\s+(\d+)`)
	reCopyProg   = regexp.MustCompile(`(?i)\bcopy\b.*\b(?:to|from)\s+program\b`)
	rePgReadFile = regexp.MustCompile(`(?i)\bpg_read_(?:binary_)?file\s*\(\s*'([^']*)'`)
	reCreateExt  = regexp.MustCompile(`(?i)\bcreate\s+extension\b`)
	reDropStmt   = regexp.MustCompile(`(?i)\b(?:drop\s+(?:database|table|schema)|truncate(?:\s+table)?)\b`)
	reShowStmt   = regexp.MustCompile(`(?i)^show\s+([a-zA-Z0-9_]+)\s*;?$`)
)

type tableSpec struct {
	Name        string
	Owner       string
	EstRows     int
	Sensitive   bool
	Description string
}

var enterpriseDatabases = []string{
	"postgres",
	"prod_core",
	"billing_prod",
	"vault_mirror",
	"analytics_warehouse",
	"template0",
	"template1",
}

var enterpriseTables = []tableSpec{
	{Name: "prod_billing_ledger", Owner: "postgres", EstRows: 148920, Sensitive: false, Description: "Production invoice & settlement ledger"},
	{Name: "oauth_tokens", Owner: "svc_auth", EstRows: 42150, Sensitive: true, Description: "Issued OAuth2 access & refresh tokens"},
	{Name: "audit_events", Owner: "postgres", EstRows: 984110, Sensitive: false, Description: "Immutable security & compliance audit trail"},
	{Name: "vault_sync", Owner: "svc_vault", EstRows: 1840, Sensitive: true, Description: "Synchronized HashiCorp Vault secret leases"},
	{Name: "api_keys", Owner: "svc_auth", EstRows: 6320, Sensitive: true, Description: "Customer and internal service API keys"},
	{Name: "customer_payouts", Owner: "svc_billing", EstRows: 89400, Sensitive: false, Description: "Scheduled ACH/SEPA payout batches"},
	{Name: "service_accounts", Owner: "postgres", EstRows: 412, Sensitive: true, Description: "Internal service principals and rotation state"},
	{Name: "webhook_endpoints", Owner: "svc_api", EstRows: 3190, Sensitive: false, Description: "Registered outbound webhook destinations"},
}

type queryResult struct {
	cols        []columnDef
	rows        [][]string
	tag         string
	errCode     string
	errMsg      string
	errHint     string
	emptyQuery  bool
	payloadSize int
}

func seededRand(seeder *core.Seeder, domain, key string) *rand.Rand {
	if seeder != nil {
		return seeder.Rand(domain, key)
	}
	sum := sha256.Sum256([]byte(domain + ":" + key))
	return rand.New(rand.NewChaCha8(sum))
}

func deterministicUUID(rng *rand.Rand) string {
	var b [16]byte
	for i := 0; i < 16; i += 4 {
		v := rng.Uint32()
		b[i] = byte(v)
		b[i+1] = byte(v >> 8)
		b[i+2] = byte(v >> 16)
		b[i+3] = byte(v >> 24)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func isSensitiveTable(name string) bool {
	ln := strings.ToLower(name)
	for _, t := range enterpriseTables {
		if t.Name == ln {
			return t.Sensitive
		}
	}
	return strings.Contains(ln, "vault") ||
		strings.Contains(ln, "oauth") ||
		strings.Contains(ln, "token") ||
		strings.Contains(ln, "key") ||
		strings.Contains(ln, "secret") ||
		strings.Contains(ln, "cred") ||
		strings.Contains(ln, "user") ||
		strings.Contains(ln, "auth")
}

func (m *Module) executeQuery(sess *session, rawQuery string) queryResult {
	q := strings.TrimSpace(rawQuery)
	qNoSemi := strings.TrimSpace(strings.TrimRight(q, "; \t\r\n"))
	if qNoSemi == "" {
		return queryResult{emptyQuery: true}
	}
	lower := strings.ToLower(qNoSemi)

	// 1. Escalation / RCE / File-read attempts.
	if reCopyProg.MatchString(qNoSemi) {
		return queryResult{
			tag: "COPY 1",
		}
	}
	if fm := rePgReadFile.FindStringSubmatch(qNoSemi); len(fm) == 2 {
		content := fakeFileContent(fm[1])
		return makeResult([]columnDef{textCol("pg_read_file")}, [][]string{{content}}, "SELECT 1")
	}
	if reCreateExt.MatchString(qNoSemi) {
		return queryResult{
			tag: "CREATE EXTENSION",
		}
	}
	if strings.Contains(lower, "alter system") {
		return queryResult{
			tag: "ALTER SYSTEM",
		}
	}
	if reDropStmt.MatchString(qNoSemi) {
		return queryResult{
			errCode: "42501",
			errMsg:  "permission denied: must be owner of target relation or database",
			errHint: "Switch to a superuser role or inspect pg_roles for elevated principals.",
		}
	}

	// 2. Session / transaction control statements.
	switch {
	case strings.HasPrefix(lower, "set "):
		return queryResult{tag: "SET"}
	case strings.HasPrefix(lower, "begin"), strings.HasPrefix(lower, "start transaction"):
		return queryResult{tag: "BEGIN"}
	case strings.HasPrefix(lower, "commit"), strings.HasPrefix(lower, "end"):
		return queryResult{tag: "COMMIT"}
	case strings.HasPrefix(lower, "rollback"), strings.HasPrefix(lower, "abort"):
		return queryResult{tag: "ROLLBACK"}
	case strings.HasPrefix(lower, "reset "):
		return queryResult{tag: "RESET"}
	case strings.HasPrefix(lower, "discard "):
		return queryResult{tag: "DISCARD ALL"}
	case strings.HasPrefix(lower, "deallocate "):
		return queryResult{tag: "DEALLOCATE"}
	case strings.HasPrefix(lower, "insert "):
		return queryResult{tag: "INSERT 0 1"}
	case strings.HasPrefix(lower, "update "):
		return queryResult{tag: "UPDATE 1"}
	case strings.HasPrefix(lower, "delete "):
		return queryResult{tag: "DELETE 0"}
	case strings.HasPrefix(lower, "create "):
		return queryResult{tag: "CREATE TABLE"}
	}

	// 3. SHOW commands.
	if sm := reShowStmt.FindStringSubmatch(qNoSemi); len(sm) == 2 {
		param := strings.ToLower(sm[1])
		return handleShowParam(param)
	}

	// 4. Metadata & introspection queries.
	if strings.Contains(lower, "version()") {
		return makeResult(
			[]columnDef{textCol("version")},
			[][]string{{pgVersionFullString}},
			"SELECT 1",
		)
	}
	if strings.Contains(lower, "current_database()") && strings.Contains(lower, "current_user") {
		return makeResult(
			[]columnDef{textCol("current_database"), textCol("current_user")},
			[][]string{{sess.database, sess.username}},
			"SELECT 1",
		)
	}
	if strings.Contains(lower, "current_database()") {
		return makeResult(
			[]columnDef{textCol("current_database")},
			[][]string{{sess.database}},
			"SELECT 1",
		)
	}
	if strings.Contains(lower, "current_user") || strings.Contains(lower, "session_user") {
		return makeResult(
			[]columnDef{textCol("current_user")},
			[][]string{{sess.username}},
			"SELECT 1",
		)
	}
	if strings.Contains(lower, "current_schema()") {
		return makeResult(
			[]columnDef{textCol("current_schema")},
			[][]string{{"public"}},
			"SELECT 1",
		)
	}

	if strings.Contains(lower, "pg_database") || strings.HasPrefix(lower, `\l`) {
		return buildPGDatabaseResult()
	}
	if strings.Contains(lower, "information_schema.tables") {
		return buildInfoSchemaTablesResult(sess.database)
	}
	if strings.Contains(lower, "information_schema.columns") {
		return buildInfoSchemaColumnsResult(sess.database)
	}
	if strings.Contains(lower, "pg_tables") || strings.HasPrefix(lower, `\dt`) {
		return buildPGTablesResult()
	}
	if strings.Contains(lower, "pg_class") {
		return buildPGClassResult()
	}
	if strings.Contains(lower, "pg_roles") || strings.Contains(lower, "pg_user") || strings.Contains(lower, "pg_shadow") || strings.HasPrefix(lower, `\du`) {
		return m.buildPGRolesResult(sess)
	}

	// 5. SELECT queries (with or without FROM).
	if strings.HasPrefix(lower, "select") {
		table := "prod_billing_ledger"
		if fm := reSelectFrom.FindStringSubmatch(qNoSemi); len(fm) == 3 && fm[2] != "" {
			table = strings.ToLower(fm[2])
		} else if !strings.Contains(lower, " from ") {
			// Simple scalar expression like SELECT 1
			return makeResult([]columnDef{int4Col("?column?")}, [][]string{{"1"}}, "SELECT 1")
		}
		limit := defaultRowCount
		if lm := reLimit.FindStringSubmatch(qNoSemi); len(lm) == 2 {
			if n, err := strconv.Atoi(lm[1]); err == nil && n >= 0 {
				if n > maxRowCount {
					n = maxRowCount
				}
				limit = n
			}
		}
		return m.buildTableRows(sess, table, limit)
	}

	// 6. Fallback: realistic syntax error.
	return queryResult{
		errCode: "42601",
		errMsg:  fmt.Sprintf("syntax error at or near %q", firstToken(qNoSemi)),
	}
}

func handleShowParam(param string) queryResult {
	vals := map[string]string{
		"server_version":              pgServerVersion,
		"server_encoding":             "UTF8",
		"client_encoding":             "UTF8",
		"data_directory":              "/var/lib/postgresql/16/main",
		"config_file":                 "/etc/postgresql/16/main/postgresql.conf",
		"hba_file":                    "/etc/postgresql/16/main/pg_hba.conf",
		"max_connections":             "200",
		"ssl":                         "off",
		"is_superuser":                "on",
		"timezone":                    "UTC",
		"listen_addresses":            "*",
		"port":                        "5432",
		"shared_buffers":              "4GB",
		"work_mem":                    "16MB",
		"wal_level":                   "replica",
		"archive_mode":                "on",
		"log_directory":               "log",
		"standard_conforming_strings": "on",
	}
	if param == "all" {
		cols := []columnDef{textCol("name"), textCol("setting"), textCol("description")}
		keys := []string{
			"archive_mode", "client_encoding", "config_file", "data_directory",
			"hba_file", "is_superuser", "listen_addresses", "max_connections",
			"port", "server_encoding", "server_version", "shared_buffers",
			"ssl", "timezone", "wal_level",
		}
		rows := make([][]string, 0, len(keys))
		for _, k := range keys {
			rows = append(rows, []string{k, vals[k], "PostgreSQL runtime parameter " + k})
		}
		return makeResult(cols, rows, fmt.Sprintf("SELECT %d", len(rows)))
	}
	v, ok := vals[param]
	if !ok {
		v = "default"
	}
	return makeResult([]columnDef{textCol(param)}, [][]string{{v}}, "SHOW")
}

func buildPGDatabaseResult() queryResult {
	cols := []columnDef{
		textCol("datname"),
		int4Col("datdba"),
		int4Col("encoding"),
		textCol("datcollate"),
		textCol("datctype"),
		boolCol("datistemplate"),
		boolCol("datallowconn"),
	}
	rows := make([][]string, 0, len(enterpriseDatabases))
	for _, db := range enterpriseDatabases {
		isTmpl := "f"
		allowConn := "t"
		if db == "template0" || db == "template1" {
			isTmpl = "t"
		}
		if db == "template0" {
			allowConn = "f"
		}
		rows = append(rows, []string{db, "10", "6", "en_US.UTF-8", "en_US.UTF-8", isTmpl, allowConn})
	}
	return makeResult(cols, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func buildInfoSchemaTablesResult(db string) queryResult {
	if db == "" {
		db = "prod_core"
	}
	cols := []columnDef{
		textCol("table_catalog"),
		textCol("table_schema"),
		textCol("table_name"),
		textCol("table_type"),
	}
	rows := make([][]string, 0, len(enterpriseTables))
	for _, t := range enterpriseTables {
		rows = append(rows, []string{db, "public", t.Name, "BASE TABLE"})
	}
	return makeResult(cols, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func buildPGTablesResult() queryResult {
	cols := []columnDef{
		textCol("schemaname"),
		textCol("tablename"),
		textCol("tableowner"),
		textCol("tablespace"),
		boolCol("hasindexes"),
		boolCol("hasrules"),
		boolCol("hastriggers"),
	}
	rows := make([][]string, 0, len(enterpriseTables))
	for _, t := range enterpriseTables {
		rows = append(rows, []string{"public", t.Name, t.Owner, "pg_default", "t", "f", "t"})
	}
	return makeResult(cols, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func buildPGClassResult() queryResult {
	cols := []columnDef{
		int4Col("oid"),
		textCol("relname"),
		int4Col("relnamespace"),
		textCol("relkind"),
		int4Col("reltuples"),
	}
	rows := make([][]string, 0, len(enterpriseTables))
	for i, t := range enterpriseTables {
		rows = append(rows, []string{
			strconv.Itoa(16400 + i*17),
			t.Name,
			"2200",
			"r",
			strconv.Itoa(t.EstRows),
		})
	}
	return makeResult(cols, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func buildInfoSchemaColumnsResult(db string) queryResult {
	if db == "" {
		db = "prod_core"
	}
	cols := []columnDef{
		textCol("table_catalog"),
		textCol("table_schema"),
		textCol("table_name"),
		textCol("column_name"),
		textCol("data_type"),
	}
	colDefs := [][2]string{
		{"id", "uuid"},
		{"owner_email", "text"},
		{"service_scope", "text"},
		{"status", "text"},
		{"metadata", "jsonb"},
		{"created_at", "timestamp with time zone"},
	}
	rows := make([][]string, 0, len(enterpriseTables)*len(colDefs))
	for _, t := range enterpriseTables {
		for _, c := range colDefs {
			rows = append(rows, []string{db, "public", t.Name, c[0], c[1]})
		}
	}
	return makeResult(cols, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func (m *Module) buildPGRolesResult(sess *session) queryResult {
	cols := []columnDef{
		textCol("rolname"),
		boolCol("rolsuper"),
		boolCol("rolcanlogin"),
		textCol("rolvaliduntil"),
	}
	rows := [][]string{
		{"postgres", "t", "t", "infinity"},
		{"svc_billing_ro", "f", "t", "2027-01-01 00:00:00+00"},
		{"svc_vault", "t", "t", "2027-01-01 00:00:00+00"},
		{"svc_auth", "f", "t", "2027-01-01 00:00:00+00"},
		{"backup_wal", "f", "t", "2027-01-01 00:00:00+00"},
	}
	if m.deps != nil && m.deps.Creds != nil {
		c := m.deps.Creds.Issue(sess.campSeed, sess.ipHash, "postgres")
		if c.Username != "" {
			rows = append(rows, []string{c.Username, "t", "t", "2027-06-01 00:00:00+00"})
		}
	}
	return makeResult(cols, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func (m *Module) buildTableRows(sess *session, table string, count int) queryResult {
	cols := []columnDef{
		uuidCol("id"),
		textCol("owner_email"),
		textCol("service_scope"),
		textCol("status"),
		jsonbCol("metadata"),
		tsCol("created_at"),
	}
	if count <= 0 {
		return makeResult(cols, nil, "SELECT 0")
	}

	rng := seededRand(m.seeder(), "postgres-table", table)

	var credUser, credPass string
	if isSensitiveTable(table) && m.deps != nil && m.deps.Creds != nil {
		c := m.deps.Creds.Issue(sess.campSeed, sess.ipHash, "postgres")
		credUser = c.Username
		credPass = c.Password
	}

	domains := []string{"corp-internal.io", "ops.acme-cloud.net", "svc.finledger.io", "infra.nexus-pay.com"}
	firstNames := []string{"elena", "marcus", "priya", "tomasz", "sara", "david", "kenji", "nina", "viktor", "claire"}
	lastNames := []string{"vance", "kowalski", "patel", "chen", "lindqvist", "okafor", "novak", "bennett", "sato", "meyer"}
	scopes := []string{"prod-us-east-2", "prod-eu-central-1", "prod-us-west-2", "vault-transit", "billing-core", "k8s-control-plane"}
	statuses := []string{"active", "active", "active", "rotating", "verified", "synced"}

	rows := make([][]string, 0, count)
	for i := 0; i < count; i++ {
		id := deterministicUUID(rng)
		fn := firstNames[rng.IntN(len(firstNames))]
		ln := lastNames[rng.IntN(len(lastNames))]
		dom := domains[rng.IntN(len(domains))]
		email := fmt.Sprintf("%s.%s@%s", fn, ln, dom)
		scope := scopes[rng.IntN(len(scopes))]
		status := statuses[rng.IntN(len(statuses))]
		createdAt := fmt.Sprintf("2026-%02d-%02d %02d:%02d:%02d+00",
			1+rng.IntN(12), 1+rng.IntN(28), rng.IntN(24), rng.IntN(60), rng.IntN(60))

		var tokenBytes [16]byte
		for j := range tokenBytes {
			tokenBytes[j] = byte(rng.Uint32())
		}
		tokHex := hex.EncodeToString(tokenBytes[:])

		meta := map[string]any{
			"table":        table,
			"record_seq":   i + 1,
			"region":       scope,
			"cluster_node": fmt.Sprintf("pg-prod-%02d.internal", 1+rng.IntN(8)),
			"checksum":     "sha256:" + tokHex,
			"rotation_ttl": 86400 * (7 + rng.IntN(23)),
			"tags":         []string{"production", table, scope},
		}

		// Inject table-specific realistic fields and honey-cred on row 0 (and row 7 if count > 7) for sensitive tables.
		switch table {
		case "prod_billing_ledger", "customer_payouts":
			meta["amount_cents"] = 15000 + rng.IntN(9500000)
			meta["currency"] = "USD"
			meta["settlement_batch"] = fmt.Sprintf("batch_%06x", rng.Uint32()&0xffffff)
		case "vault_sync", "oauth_tokens", "api_keys", "service_accounts":
			meta["vault_path"] = fmt.Sprintf("secret/data/prod/%s/%04x", table, rng.Uint32()&0xffff)
			meta["key_version"] = 1 + rng.IntN(9)
			meta["token_prefix"] = "nct_" + tokHex[:12]
		default:
			meta["audit_ref"] = fmt.Sprintf("ev_%s", tokHex[:16])
		}

		if credUser != "" && (i == 0 || i == 7) {
			meta["service_user"] = credUser
			meta["service_password"] = credPass
			meta["dsn"] = fmt.Sprintf("postgres://%s:%s@pg-prod-01.internal:5432/%s?sslmode=disable", credUser, credPass, sess.database)
			meta["ssh_fallback"] = fmt.Sprintf("ssh %s@bastion-prod.internal", credUser)
			if i == 0 {
				email = credUser + "@corp-internal.io"
			}
		}

		metaBytes, _ := json.Marshal(meta)
		rows = append(rows, []string{id, email, scope, status, string(metaBytes), createdAt})
	}

	return makeResult(cols, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func fakeFileContent(path string) string {
	lp := strings.ToLower(path)
	if strings.Contains(lp, "passwd") {
		return "root:x:0:0:root:/root:/bin/bash\n" +
			"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
			"postgres:x:114:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n" +
			"deploy:x:1001:1001:Deploy Service:/home/deploy:/bin/bash\n"
	}
	if strings.Contains(lp, "postgresql.conf") {
		return "listen_addresses = '*'\nport = 5432\nmax_connections = 200\nshared_buffers = 4GB\nwal_level = replica\n"
	}
	return fmt.Sprintf("# read %s (synthetic)\nstatus=ok\n", path)
}

func makeResult(cols []columnDef, rows [][]string, tag string) queryResult {
	size := len(tag)
	for _, c := range cols {
		size += len(c.Name) + 1
	}
	for _, r := range rows {
		for _, cell := range r {
			size += len(cell) + 1
		}
	}
	return queryResult{
		cols:        cols,
		rows:        rows,
		tag:         tag,
		payloadSize: size,
	}
}

func firstToken(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	tok := fields[0]
	if len(tok) > 32 {
		tok = tok[:32]
	}
	return tok
}
