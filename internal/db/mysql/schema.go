package mysql

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
)

var (
	defaultDatabases = []string{
		"information_schema",
		"mysql",
		"prod_billing",
		"auth_vault",
		"analytics_warehouse",
	}

	defaultTables = []string{
		"users",
		"oauth_tokens",
		"billing_ledger",
		"api_secrets",
		"audit_log",
	}

	reUseDB         = regexp.MustCompile(`(?i)^USE\s+` + "`?" + `([A-Za-z0-9_$-]+)` + "`?")
	reDescribeTable = regexp.MustCompile(`(?i)^(?:DESCRIBE|DESC|EXPLAIN)\s+(?:` + "`?" + `[A-Za-z0-9_$-]+` + "`?" + `\.)?` + "`?" + `([A-Za-z0-9_$-]+)` + "`?")
	reShowColumns   = regexp.MustCompile(`(?i)^SHOW\s+(?:FULL\s+)?(?:COLUMNS|FIELDS)\s+FROM\s+(?:` + "`?" + `[A-Za-z0-9_$-]+` + "`?" + `\.)?` + "`?" + `([A-Za-z0-9_$-]+)` + "`?")
	reShowCreate    = regexp.MustCompile(`(?i)^SHOW\s+CREATE\s+TABLE\s+(?:` + "`?" + `[A-Za-z0-9_$-]+` + "`?" + `\.)?` + "`?" + `([A-Za-z0-9_$-]+)` + "`?")
	reSelectFrom    = regexp.MustCompile(`(?i)\bFROM\s+(?:` + "`?" + `([A-Za-z0-9_$-]+)` + "`?" + `\.)?` + "`?" + `([A-Za-z0-9_$-]+)` + "`?")
	reIntoOutfile   = regexp.MustCompile(`(?i)\bINTO\s+(?:OUTFILE|DUMPFILE)\b`)
	reSQLMapPattern = regexp.MustCompile(`(?i)(?:\bSLEEP\s*\(|\bBENCHMARK\s*\(|\bUNION\s+ALL\s+SELECT\b)`)
)

type tableColumnSpec struct {
	Field   string
	Type    string
	Null    string
	Key     string
	Default string
	Extra   string
}

var tableSchemas = map[string][]tableColumnSpec{
	"users": {
		{Field: "id", Type: "bigint unsigned", Null: "NO", Key: "PRI", Default: "", Extra: "auto_increment"},
		{Field: "user_uuid", Type: "char(36)", Null: "NO", Key: "UNI", Default: "", Extra: ""},
		{Field: "username", Type: "varchar(64)", Null: "NO", Key: "UNI", Default: "", Extra: ""},
		{Field: "email", Type: "varchar(128)", Null: "NO", Key: "MUL", Default: "", Extra: ""},
		{Field: "role", Type: "varchar(32)", Null: "NO", Key: "", Default: "member", Extra: ""},
		{Field: "metadata", Type: "json", Null: "YES", Key: "", Default: "", Extra: ""},
		{Field: "created_at", Type: "timestamp", Null: "NO", Key: "", Default: "CURRENT_TIMESTAMP", Extra: ""},
	},
	"oauth_tokens": {
		{Field: "id", Type: "bigint unsigned", Null: "NO", Key: "PRI", Default: "", Extra: "auto_increment"},
		{Field: "token_uuid", Type: "char(36)", Null: "NO", Key: "UNI", Default: "", Extra: ""},
		{Field: "client_id", Type: "varchar(64)", Null: "NO", Key: "MUL", Default: "", Extra: ""},
		{Field: "access_token", Type: "varchar(128)", Null: "NO", Key: "", Default: "", Extra: ""},
		{Field: "scopes", Type: "json", Null: "NO", Key: "", Default: "", Extra: ""},
		{Field: "expires_at", Type: "timestamp", Null: "NO", Key: "", Default: "", Extra: ""},
	},
	"billing_ledger": {
		{Field: "id", Type: "bigint unsigned", Null: "NO", Key: "PRI", Default: "", Extra: "auto_increment"},
		{Field: "tx_uuid", Type: "char(36)", Null: "NO", Key: "UNI", Default: "", Extra: ""},
		{Field: "account_id", Type: "varchar(64)", Null: "NO", Key: "MUL", Default: "", Extra: ""},
		{Field: "amount_cents", Type: "bigint", Null: "NO", Key: "", Default: "0", Extra: ""},
		{Field: "currency", Type: "char(3)", Null: "NO", Key: "", Default: "USD", Extra: ""},
		{Field: "status", Type: "varchar(24)", Null: "NO", Key: "", Default: "settled", Extra: ""},
		{Field: "metadata", Type: "json", Null: "YES", Key: "", Default: "", Extra: ""},
		{Field: "recorded_at", Type: "timestamp", Null: "NO", Key: "", Default: "CURRENT_TIMESTAMP", Extra: ""},
	},
	"api_secrets": {
		{Field: "id", Type: "bigint unsigned", Null: "NO", Key: "PRI", Default: "", Extra: "auto_increment"},
		{Field: "secret_uuid", Type: "char(36)", Null: "NO", Key: "UNI", Default: "", Extra: ""},
		{Field: "service_name", Type: "varchar(64)", Null: "NO", Key: "MUL", Default: "", Extra: ""},
		{Field: "principal", Type: "varchar(64)", Null: "NO", Key: "", Default: "", Extra: ""},
		{Field: "secret_value", Type: "varchar(128)", Null: "NO", Key: "", Default: "", Extra: ""},
		{Field: "config_json", Type: "json", Null: "NO", Key: "", Default: "", Extra: ""},
		{Field: "rotated_at", Type: "timestamp", Null: "NO", Key: "", Default: "CURRENT_TIMESTAMP", Extra: ""},
	},
	"audit_log": {
		{Field: "id", Type: "bigint unsigned", Null: "NO", Key: "PRI", Default: "", Extra: "auto_increment"},
		{Field: "event_uuid", Type: "char(36)", Null: "NO", Key: "UNI", Default: "", Extra: ""},
		{Field: "actor", Type: "varchar(64)", Null: "NO", Key: "MUL", Default: "", Extra: ""},
		{Field: "action", Type: "varchar(64)", Null: "NO", Key: "", Default: "", Extra: ""},
		{Field: "resource", Type: "varchar(128)", Null: "NO", Key: "", Default: "", Extra: ""},
		{Field: "details", Type: "json", Null: "YES", Key: "", Default: "", Extra: ""},
		{Field: "created_at", Type: "timestamp", Null: "NO", Key: "", Default: "CURRENT_TIMESTAMP", Extra: ""},
	},
}

type queryResult struct {
	isOK         bool
	affectedRows uint64
	schema       string
	table        string
	cols         []ColumnDef
	rows         [][]string
}

func (r *queryResult) byteEstimate() int {
	total := 0
	for _, c := range r.cols {
		total += len(c.Name) + 1
	}
	for _, row := range r.rows {
		for _, cell := range row {
			total += len(cell) + 1
		}
	}
	return total
}

func executeQuery(sess *session, rawQuery string, seeder *core.Seeder, creds *honeycreds.Manager) queryResult {
	q := strings.TrimSpace(rawQuery)
	q = strings.TrimRight(q, "; \t\r\n")
	upper := strings.ToUpper(q)

	db := sess.db
	if db == "" {
		db = "prod_billing"
	}

	// Detect INTO OUTFILE / INTO DUMPFILE — pretend success to keep attacker engaged.
	if reIntoOutfile.MatchString(q) {
		return queryResult{isOK: true, affectedRows: 1}
	}

	// USE <db>
	if m := reUseDB.FindStringSubmatch(q); len(m) == 2 {
		sess.db = m[1]
		return queryResult{isOK: true}
	}

	// SHOW DATABASES / SHOW SCHEMAS
	if strings.HasPrefix(upper, "SHOW DATABASES") || strings.HasPrefix(upper, "SHOW SCHEMAS") {
		rows := make([][]string, len(defaultDatabases))
		for i, d := range defaultDatabases {
			rows[i] = []string{d}
		}
		return queryResult{
			schema: "information_schema",
			table:  "SCHEMATA",
			cols:   []ColumnDef{{Name: "Database", Type: fieldTypeVarString, Length: 64}},
			rows:   rows,
		}
	}

	// SHOW [FULL] TABLES
	if strings.HasPrefix(upper, "SHOW TABLES") || strings.HasPrefix(upper, "SHOW FULL TABLES") {
		colName := "Tables_in_" + db
		cols := []ColumnDef{{Name: colName, Type: fieldTypeVarString, Length: 64}}
		full := strings.HasPrefix(upper, "SHOW FULL TABLES")
		if full {
			cols = append(cols, ColumnDef{Name: "Table_type", Type: fieldTypeVarString, Length: 16})
		}
		rows := make([][]string, len(defaultTables))
		for i, t := range defaultTables {
			if full {
				rows[i] = []string{t, "BASE TABLE"}
			} else {
				rows[i] = []string{t}
			}
		}
		return queryResult{
			schema: db,
			table:  "TABLES",
			cols:   cols,
			rows:   rows,
		}
	}

	// DESCRIBE / DESC / SHOW COLUMNS FROM <table>
	if tbl, ok := matchDescribeTable(q); ok {
		return describeTableResult(db, tbl)
	}

	// SHOW CREATE TABLE <table>
	if m := reShowCreate.FindStringSubmatch(q); len(m) == 2 {
		tbl := strings.ToLower(m[1])
		ddl := buildCreateTableDDL(tbl)
		return queryResult{
			schema: db,
			table:  tbl,
			cols: []ColumnDef{
				{Name: "Table", Type: fieldTypeVarString, Length: 64},
				{Name: "Create Table", Type: fieldTypeVarString, Length: 4096},
			},
			rows: [][]string{{tbl, ddl}},
		}
	}

	// SHOW VARIABLES / SHOW STATUS / SHOW GRANTS
	if strings.HasPrefix(upper, "SHOW VARIABLES") || strings.HasPrefix(upper, "SHOW GLOBAL VARIABLES") || strings.HasPrefix(upper, "SHOW SESSION VARIABLES") {
		return queryResult{
			schema: "performance_schema",
			table:  "variables",
			cols: []ColumnDef{
				{Name: "Variable_name", Type: fieldTypeVarString, Length: 64},
				{Name: "Value", Type: fieldTypeVarString, Length: 255},
			},
			rows: [][]string{
				{"version", mysqlServerVersion},
				{"version_comment", "(Ubuntu)"},
				{"datadir", "/var/lib/mysql/"},
				{"secure_file_priv", ""},
				{"character_set_server", "utf8mb4"},
				{"max_connections", "151"},
			},
		}
	}
	if strings.HasPrefix(upper, "SHOW GRANTS") {
		user := sess.username
		if user == "" {
			user = "root"
		}
		return queryResult{
			cols: []ColumnDef{{Name: fmt.Sprintf("Grants for %s@%%", user), Type: fieldTypeVarString, Length: 255}},
			rows: [][]string{{fmt.Sprintf("GRANT ALL PRIVILEGES ON *.* TO `%s`@`%%` WITH GRANT OPTION", user)}},
		}
	}
	if strings.HasPrefix(upper, "SHOW ") {
		return queryResult{
			cols: []ColumnDef{
				{Name: "Variable_name", Type: fieldTypeVarString, Length: 64},
				{Name: "Value", Type: fieldTypeVarString, Length: 128},
			},
			rows: [][]string{
				{"Threads_connected", "7"},
				{"Uptime", "1482910"},
			},
		}
	}

	// Version queries: SELECT @@version, SELECT VERSION(), SELECT @@version_comment
	if strings.Contains(upper, "@@VERSION_COMMENT") {
		return queryResult{
			cols: []ColumnDef{{Name: "@@version_comment", Type: fieldTypeVarString, Length: 64}},
			rows: [][]string{{"(Ubuntu)"}},
		}
	}
	if strings.Contains(upper, "@@VERSION") || strings.Contains(upper, "VERSION()") {
		colName := "@@version"
		if strings.Contains(upper, "VERSION()") {
			colName = "VERSION()"
		}
		return queryResult{
			cols: []ColumnDef{{Name: colName, Type: fieldTypeVarString, Length: 64}},
			rows: [][]string{{mysqlServerVersion}},
		}
	}

	// SELECT DATABASE() / USER() / CURRENT_USER() / @@hostname
	if strings.Contains(upper, "DATABASE()") && !reSelectFrom.MatchString(q) {
		return queryResult{
			cols: []ColumnDef{{Name: "DATABASE()", Type: fieldTypeVarString, Length: 64}},
			rows: [][]string{{db}},
		}
	}
	if (strings.Contains(upper, "CURRENT_USER()") || strings.Contains(upper, "USER()")) && !reSelectFrom.MatchString(q) {
		u := sess.username
		if u == "" {
			u = "root"
		}
		return queryResult{
			cols: []ColumnDef{{Name: "USER()", Type: fieldTypeVarString, Length: 64}},
			rows: [][]string{{u + "@localhost"}},
		}
	}
	if strings.Contains(upper, "@@HOSTNAME") && !reSelectFrom.MatchString(q) {
		return queryResult{
			cols: []ColumnDef{{Name: "@@hostname", Type: fieldTypeVarString, Length: 64}},
			rows: [][]string{{"db-prod-01"}},
		}
	}

	// SELECT ... FROM <table>
	if strings.HasPrefix(upper, "SELECT") && reSelectFrom.MatchString(q) {
		m := reSelectFrom.FindStringSubmatch(q)
		targetDB := db
		if len(m) >= 2 && m[1] != "" {
			targetDB = m[1]
		}
		table := "users"
		if len(m) >= 3 && m[2] != "" {
			table = strings.ToLower(m[2])
		}
		return selectTableResult(sess, targetDB, table, seeder, creds)
	}

	// Generic SELECT (e.g. SELECT 1, SELECT SLEEP(5), etc.)
	if strings.HasPrefix(upper, "SELECT") {
		return queryResult{
			cols: []ColumnDef{{Name: "result", Type: fieldTypeVarString, Length: 64}},
			rows: [][]string{{"1"}},
		}
	}

	// DDL/DML/session commands: SET, LOCK/UNLOCK, BEGIN/COMMIT/ROLLBACK, INSERT/UPDATE/DELETE/CREATE/DROP/ALTER.
	return queryResult{isOK: true}
}

func matchDescribeTable(q string) (string, bool) {
	if m := reDescribeTable.FindStringSubmatch(q); len(m) == 2 {
		return strings.ToLower(m[1]), true
	}
	if m := reShowColumns.FindStringSubmatch(q); len(m) == 2 {
		return strings.ToLower(m[1]), true
	}
	return "", false
}

func schemaForTable(table string) []tableColumnSpec {
	if s, ok := tableSchemas[table]; ok {
		return s
	}
	return []tableColumnSpec{
		{Field: "id", Type: "bigint unsigned", Null: "NO", Key: "PRI", Default: "", Extra: "auto_increment"},
		{Field: "record_uuid", Type: "char(36)", Null: "NO", Key: "UNI", Default: "", Extra: ""},
		{Field: "name", Type: "varchar(64)", Null: "NO", Key: "MUL", Default: "", Extra: ""},
		{Field: "payload", Type: "json", Null: "NO", Key: "", Default: "", Extra: ""},
		{Field: "updated_at", Type: "timestamp", Null: "NO", Key: "", Default: "CURRENT_TIMESTAMP", Extra: ""},
	}
}

func describeTableResult(db, table string) queryResult {
	specs := schemaForTable(table)
	cols := []ColumnDef{
		{Name: "Field", Type: fieldTypeVarString, Length: 64},
		{Name: "Type", Type: fieldTypeVarString, Length: 64},
		{Name: "Null", Type: fieldTypeVarString, Length: 8},
		{Name: "Key", Type: fieldTypeVarString, Length: 8},
		{Name: "Default", Type: fieldTypeVarString, Length: 64},
		{Name: "Extra", Type: fieldTypeVarString, Length: 64},
	}
	rows := make([][]string, len(specs))
	for i, s := range specs {
		rows[i] = []string{s.Field, s.Type, s.Null, s.Key, s.Default, s.Extra}
	}
	return queryResult{
		schema: db,
		table:  table,
		cols:   cols,
		rows:   rows,
	}
}

func buildCreateTableDDL(table string) string {
	specs := schemaForTable(table)
	var b strings.Builder
	fmt.Fprintf(&b, "CREATE TABLE `%s` (\n", table)
	for i, s := range specs {
		fmt.Fprintf(&b, "  `%s` %s", s.Field, s.Type)
		if s.Null == "NO" {
			b.WriteString(" NOT NULL")
		}
		if s.Extra != "" {
			b.WriteString(" " + strings.ToUpper(s.Extra))
		}
		if i < len(specs)-1 {
			b.WriteString(",\n")
		} else {
			b.WriteString(",\n  PRIMARY KEY (`id`)\n")
		}
	}
	b.WriteString(") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci")
	return b.String()
}

func selectTableResult(sess *session, db, table string, seeder *core.Seeder, creds *honeycreds.Manager) queryResult {
	var credUser, credPass string
	if creds != nil {
		c := creds.Issue(sess.campSeed, sess.ipHash, "mysql")
		credUser = c.Username
		credPass = c.Password
	}

	rng := seededRand(seeder, "mysql-rows", db+"."+table)
	rowCount := 15 + rng.IntN(26) // 15..40 deterministic rows
	honeyIdx := 2                 // deterministic row carrying the honey-cred
	if honeyIdx >= rowCount {
		honeyIdx = 0
	}

	specs := schemaForTable(table)
	cols := make([]ColumnDef, len(specs))
	for i, s := range specs {
		colType := fieldTypeVarString
		if strings.HasPrefix(s.Type, "bigint") {
			colType = fieldTypeLong
		} else if s.Type == "json" {
			colType = fieldTypeJSON
		}
		cols[i] = ColumnDef{Name: s.Field, Type: colType, Length: 512}
	}

	rows := make([][]string, rowCount)
	baseTime := time.Date(2025, 11, 14, 8, 30, 0, 0, time.UTC)

	for i := 0; i < rowCount; i++ {
		id := strconv.Itoa(i + 1)
		uid := deterministicUUID(rng)
		ts := baseTime.Add(time.Duration(i*3617) * time.Second).Format("2006-01-02 15:04:05")
		isHoney := i == honeyIdx && credUser != "" && credPass != ""

		switch table {
		case "users":
			uname := fmt.Sprintf("svc_user_%03d", i+1)
			email := fmt.Sprintf("ops.%03d@corp-internal.local", i+1)
			role := pick(rng, []string{"admin", "operator", "billing_ro", "service_account", "auditor"})
			metaMap := map[string]any{
				"region":      pick(rng, []string{"us-east-1", "eu-central-1", "ap-southeast-1"}),
				"mfa_enabled": i%3 != 0,
				"ssh_access":  true,
				"quota_tier":  pick(rng, []string{"enterprise", "internal", "prod"}),
			}
			if isHoney {
				uname = credUser
				email = credUser + "@corp-internal.local"
				role = "service_admin"
				metaMap["ssh_user"] = credUser
				metaMap["initial_password"] = credPass
				metaMap["vault_sync"] = true
			}
			meta, _ := json.Marshal(metaMap)
			rows[i] = []string{id, uid, uname, email, role, string(meta), ts}

		case "oauth_tokens":
			clientID := fmt.Sprintf("cli_%04x_%02d", rng.Uint32()&0xffff, i+1)
			tok := fmt.Sprintf("tok_live_%08x%08x", rng.Uint32(), rng.Uint32())
			scopesMap := map[string]any{
				"scopes":     []string{"read:billing", "write:ledger", "admin:secrets"},
				"grant_type": "client_credentials",
				"issuer":     "https://auth.corp-internal.local",
			}
			if isHoney {
				clientID = credUser
				tok = credPass
				scopesMap["service_user"] = credUser
				scopesMap["service_secret"] = credPass
			}
			scopes, _ := json.Marshal(scopesMap)
			exp := baseTime.Add(time.Duration(720+i*12) * time.Hour).Format("2006-01-02 15:04:05")
			rows[i] = []string{id, uid, clientID, tok, string(scopes), exp}

		case "billing_ledger":
			acct := fmt.Sprintf("acct_%06d", 100400+i*13)
			amt := strconv.FormatInt(int64(1500+rng.IntN(985000)), 10)
			curr := pick(rng, []string{"USD", "EUR", "GBP"})
			status := pick(rng, []string{"settled", "pending", "reconciled"})
			metaMap := map[string]any{
				"invoice_id":  fmt.Sprintf("INV-2025-%05d", 40000+i),
				"processor":   pick(rng, []string{"stripe_prod", "adyen_eu", "wire_ach"}),
				"cost_center": fmt.Sprintf("CC-%03d", 100+(i%9)),
			}
			if isHoney {
				metaMap["reconcile_user"] = credUser
				metaMap["reconcile_pass"] = credPass
			}
			meta, _ := json.Marshal(metaMap)
			rows[i] = []string{id, uid, acct, amt, curr, status, string(meta), ts}

		case "api_secrets":
			svc := pick(rng, []string{"vault-sync", "stripe-gateway", "k8s-deployer", "redis-cache", "s3-backup", "ssh-bastion"})
			principal := fmt.Sprintf("svc_%s_%02d", strings.ReplaceAll(svc, "-", "_"), i+1)
			secretVal := fmt.Sprintf("sk_prod_%08x%08x", rng.Uint32(), rng.Uint32())
			cfgMap := map[string]any{
				"env":           "production",
				"rotation_days": 30,
				"endpoints":     []string{"ssh://10.24.0.10:22", "redis://10.24.0.12:6379", "mysql://10.24.0.15:3306"},
				"checksum":      fmt.Sprintf("%08x", rng.Uint32()),
			}
			if isHoney {
				svc = "prod-bastion-sync"
				principal = credUser
				secretVal = credPass
				cfgMap["username"] = credUser
				cfgMap["password"] = credPass
				cfgMap["note"] = "shared emergency deploy credential"
			}
			cfgJSON, _ := json.Marshal(cfgMap)
			rows[i] = []string{id, uid, svc, principal, secretVal, string(cfgJSON), ts}

		case "audit_log":
			actor := fmt.Sprintf("svc_worker_%02d", (i%8)+1)
			action := pick(rng, []string{"secret.read", "ledger.export", "token.issue", "role.grant", "db.snapshot"})
			res := fmt.Sprintf("/v1/prod/%s/%04x", pick(rng, []string{"billing", "vault", "users", "keys"}), rng.Uint32()&0xffff)
			detMap := map[string]any{
				"src_ip":     fmt.Sprintf("10.24.%d.%d", i%16, 10+(i%200)),
				"request_id": deterministicUUID(rng),
				"status":     "allowed",
			}
			if isHoney {
				actor = credUser
				detMap["credential_ref"] = credUser
				detMap["credential_secret"] = credPass
			}
			detJSON, _ := json.Marshal(detMap)
			rows[i] = []string{id, uid, actor, action, res, string(detJSON), ts}

		default:
			name := fmt.Sprintf("%s_entry_%03d", table, i+1)
			payloadMap := map[string]any{
				"table":   table,
				"db":      db,
				"seq":     i + 1,
				"tag":     fmt.Sprintf("cfg_v3_%04x", rng.Uint32()&0xffff),
				"enabled": true,
			}
			if isHoney {
				payloadMap["service_user"] = credUser
				payloadMap["service_password"] = credPass
			}
			payloadJSON, _ := json.Marshal(payloadMap)
			rows[i] = []string{id, uid, name, string(payloadJSON), ts}
		}
	}

	return queryResult{
		schema: db,
		table:  table,
		cols:   cols,
		rows:   rows,
	}
}

func seededRand(seeder *core.Seeder, proto, resource string) *rand.Rand {
	if seeder != nil {
		return seeder.Rand(proto, resource)
	}
	sum := sha256.Sum256([]byte(proto + ":" + resource))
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
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant RFC 4122
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func pick(rng *rand.Rand, items []string) string {
	if len(items) == 0 {
		return ""
	}
	return items[rng.IntN(len(items))]
}
