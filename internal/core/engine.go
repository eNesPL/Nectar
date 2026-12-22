package core

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
)

//go:embed corpusdata/blocks.json
var embeddedCorpus []byte

const (
	defaultLargeBytes = 16384
	defaultSmallBytes = 8192
	fallbackClaudeRat = 1.10
	fallbackSPRat     = 1.15
)

var (
	modules = []string{
		"auth", "billing", "ledger", "vault", "ingress", "gateway",
		"scheduler", "telemetry", "identity", "registry", "storage",
		"federation", "policy", "audit", "quota", "routing",
	}
	clusters = []string{
		"prod-us-east-2", "prod-us-west-2", "prod-eu-central-1",
		"prod-eu-west-1", "stage-iad-01", "core-fra-02",
	}
	hostPrefixes = []string{
		"prod-iad", "prod-fra", "prod-sfo", "core-ams", "edge-waw", "node-dub",
	}
	defaultUsers = []string{
		"svc_deploy", "svc_backup_wal", "sre_oncall", "vault_sync", "app_runner",
	}
	metricNames = []string{
		"grpc_req_p99_ms", "wal_lag_bytes", "pool_active_conn",
		"raft_term_delta", "cache_hit_ratio", "tls_hs_err_cnt",
		"queue_depth_cur", "kv_cache_pct", "mem_rss_mib", "cpu_throttled_us",
	}
)

type corpusFile struct {
	Version     int           `json:"version"`
	Tokenizer   string        `json:"tokenizer"`
	Estimated   bool          `json:"estimated"`
	ClaudeRatio float64       `json:"claude_ratio"`
	SPRatio     float64       `json:"sp_ratio"`
	Blocks      []corpusBlock `json:"blocks"`
}

type corpusBlock struct {
	ID       string      `json:"id"`
	Kind     string      `json:"kind"`
	Category string      `json:"category"`
	Title    string      `json:"title"`
	Body     string      `json:"body"`
	Tokens   TokenCounts `json:"tokens"`
}

type segment struct {
	lit []byte // non-empty for literal segments
	ph  string // non-empty for placeholder key (e.g. "hostname")
}

type compiledBlock struct {
	id       string
	kind     DocKind
	category string
	title    string
	rawLen   int
	tokens   TokenCounts
	segs     []segment
}

// Engine is a thread-safe, stateless deterministic CFG document generator
// backed by an embedded pre-tokenized technical corpus.
type Engine struct {
	seeder      *Seeder
	tokenizer   string
	estimated   bool
	claudeRatio float64
	spRatio     float64
	totalBlocks int
	byKind      map[DocKind][]compiledBlock
	smallOrder  map[DocKind][]int // indices into byKind[kind], sorted ascending by rawLen
}

// Ensure Engine implements Generator.
var _ Generator = (*Engine)(nil)

// NewEngine constructs an immutable, thread-safe Engine using the embedded corpus.
func NewEngine(s *Seeder) (*Engine, error) {
	if s == nil {
		return nil, errors.New("core: seeder must not be nil")
	}

	var cf corpusFile
	if err := json.Unmarshal(embeddedCorpus, &cf); err != nil {
		return nil, fmt.Errorf("core: decode embedded corpus: %w", err)
	}
	if len(cf.Blocks) == 0 {
		return nil, errors.New("core: embedded corpus contains no blocks")
	}

	cRatio := cf.ClaudeRatio
	if cRatio <= 0 {
		cRatio = fallbackClaudeRat
	}
	sRatio := cf.SPRatio
	if sRatio <= 0 {
		sRatio = fallbackSPRat
	}

	byKind := make(map[DocKind][]compiledBlock, 9)
	for _, b := range cf.Blocks {
		kind := DocKind(b.Kind)
		cb := compiledBlock{
			id:       b.ID,
			kind:     kind,
			category: b.Category,
			title:    b.Title,
			rawLen:   len(b.Body),
			tokens:   b.Tokens,
			segs:     parseSegments(b.Body),
		}
		byKind[kind] = append(byKind[kind], cb)
	}

	smallOrder := make(map[DocKind][]int, len(byKind))
	for k, list := range byKind {
		idxs := make([]int, len(list))
		for i := range idxs {
			idxs[i] = i
		}
		sort.Slice(idxs, func(i, j int) bool {
			return list[idxs[i]].rawLen < list[idxs[j]].rawLen
		})
		smallOrder[k] = idxs
	}

	return &Engine{
		seeder:      s,
		tokenizer:   cf.Tokenizer,
		estimated:   cf.Estimated,
		claudeRatio: cRatio,
		spRatio:     sRatio,
		totalBlocks: len(cf.Blocks),
		byKind:      byKind,
		smallOrder:  smallOrder,
	}, nil
}

// BlockCount returns the total number of embedded corpus blocks.
func (e *Engine) BlockCount() int { return e.totalBlocks }

// Tokenizer returns the tokenizer name used when pre-computing block counts.
func (e *Engine) Tokenizer() string { return e.tokenizer }

// Estimated reports whether non-o200k token counts are calibrated estimates.
func (e *Engine) Estimated() bool { return e.estimated }

// parseSegments splits text on {{key}} placeholders without regex backtracking.
func parseSegments(s string) []segment {
	var segs []segment
	pos := 0
	for pos < len(s) {
		open := strings.Index(s[pos:], "{{")
		if open < 0 {
			segs = append(segs, segment{lit: []byte(s[pos:])})
			break
		}
		if open > 0 {
			segs = append(segs, segment{lit: []byte(s[pos : pos+open])})
		}
		after := pos + open + 2
		closeIdx := strings.Index(s[after:], "}}")
		if closeIdx < 0 {
			segs = append(segs, segment{lit: []byte(s[pos+open:])})
			break
		}
		key := s[after : after+closeIdx]
		if isValidPlaceholder(key) {
			segs = append(segs, segment{ph: key})
			pos = after + closeIdx + 2
		} else {
			segs = append(segs, segment{lit: []byte(s[pos+open : after])})
			pos = after
		}
	}
	return segs
}

func isValidPlaceholder(k string) bool {
	if len(k) == 0 || len(k) > 48 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func defaultTargetBytes(kind DocKind) int {
	switch kind {
	case KindLog, KindConfig, KindText:
		return defaultSmallBytes
	default:
		return defaultLargeBytes
	}
}

func normalizeKind(k DocKind) DocKind {
	switch k {
	case KindHTML, KindJSON, KindYAML, KindLog, KindConfig, KindMarkdown, KindText, KindSQL, KindNetCLI:
		return k
	default:
		return KindText
	}
}

// docCtx holds per-request deterministic metadata and variable bindings.
type docCtx struct {
	kind       DocKind
	docID      string
	module     string
	refModule  string
	cluster    string
	rev        string
	page       int
	pages      int
	refID      string
	refPath    string
	hostname   string
	user       string
	password   string
	canary     string
	ts         string
	ip         string
	uuid       string
	cursor     string
	links      []string
	userVars   map[string]string
	usedKeys   map[string]bool
	extraBytes int
}

func (e *Engine) buildDocCtx(req GenRequest, kind DocKind, rng *rand.Rand) docCtx {
	mod := modules[rng.IntN(len(modules))]
	refMod := modules[rng.IntN(len(modules))]
	ver := 1 + rng.IntN(5)
	minor := rng.IntN(10)
	rev := fmt.Sprintf("%d.%d", ver, minor)
	refVer := 1 + rng.IntN(5)
	pages := 12 + rng.IntN(48)
	page := 1 + rng.IntN(pages)

	var hexBuf [8]byte
	u := rng.Uint64()
	for i := 0; i < 8; i++ {
		hexBuf[i] = byte(u >> (8 * i))
	}
	hexID := hex.EncodeToString(hexBuf[:2])
	hexRef := hex.EncodeToString(hexBuf[2:4])
	hexCur := hex.EncodeToString(hexBuf[4:8])

	docID := fmt.Sprintf("cfg_v%d_%s_0x%s", ver, mod, hexID)
	refID := fmt.Sprintf("cfg_v%d_%s_0x%s", refVer, refMod, hexRef)
	refPath := fmt.Sprintf("/internal-docs/%s/rev-%s/%s", refMod, rev, refID)

	host := fmt.Sprintf("%s-%02d.internal.local", hostPrefixes[rng.IntN(len(hostPrefixes))], 1+rng.IntN(48))
	user := defaultUsers[rng.IntN(len(defaultUsers))]
	cluster := clusters[rng.IntN(len(clusters))]
	ip := fmt.Sprintf("10.%d.%d.%d", 16+rng.IntN(200), rng.IntN(250), 1+rng.IntN(250))

	day := 1 + rng.IntN(28)
	month := 1 + rng.IntN(12)
	hr := rng.IntN(24)
	min := rng.IntN(60)
	sec := rng.IntN(60)
	ts := fmt.Sprintf("2026-%02d-%02dT%02d:%02d:%02dZ", month, day, hr, min, sec)

	uuid := fmt.Sprintf("%08x-%04x-4%03x-%x%03x-%012x",
		rng.Uint32(),
		rng.Uint32()&0xffff,
		rng.Uint32()&0x0fff,
		8+rng.IntN(4),
		rng.Uint32()&0x0fff,
		rng.Uint64()&0xffffffffffff,
	)

	nextPage := page + 1
	if nextPage > pages {
		nextPage = 1
	}

	// Build 5 deterministic unique labyrinth links.
	links := make([]string, 0, 5)
	seen := make(map[string]bool, 5)
	addLink := func(l string) {
		if !seen[l] {
			seen[l] = true
			links = append(links, l)
		}
	}
	addLink(refPath)
	addLink(fmt.Sprintf("/docs/rev-%s/%s-%s?page=%d", rev, mod, hexID, nextPage))
	addLink(fmt.Sprintf("/internal-docs/%s/exceptions-0x%s", refMod, hexCur[:4]))
	addLink(fmt.Sprintf("/api/v%d/%s/snapshots/%s", ver, mod, docID))
	altMod := modules[rng.IntN(len(modules))]
	addLink(fmt.Sprintf("/internal-docs/%s/rev-%d.%d/index-%s", altMod, refVer, rng.IntN(9), hexCur[4:]))

	ctx := docCtx{
		kind:      kind,
		docID:     docID,
		module:    mod,
		refModule: refMod,
		cluster:   cluster,
		rev:       rev,
		page:      page,
		pages:     pages,
		refID:     refID,
		refPath:   refPath,
		hostname:  host,
		user:      user,
		password:  "REDACTED_VAULT_LEASE",
		canary:    fmt.Sprintf("cnr_%s_%s", mod, hexCur),
		ts:        ts,
		ip:        ip,
		uuid:      uuid,
		cursor:    "cur_" + hexCur + hexID,
		links:     links,
		userVars:  req.Vars,
	}

	if len(req.Vars) > 0 {
		ctx.usedKeys = make(map[string]bool, len(req.Vars))
		if v, ok := req.Vars["hostname"]; ok {
			ctx.hostname = v
		}
		if v, ok := req.Vars["user"]; ok {
			ctx.user = v
		}
		if v, ok := req.Vars["password"]; ok {
			ctx.password = v
		}
		if v, ok := req.Vars["canary"]; ok {
			ctx.canary = v
		}
		if v, ok := req.Vars["module"]; ok {
			ctx.module = v
		}
		if v, ok := req.Vars["cluster"]; ok {
			ctx.cluster = v
		}
		if v, ok := req.Vars["id"]; ok {
			ctx.docID = v
		}
		if v, ok := req.Vars["ip"]; ok {
			ctx.ip = v
		}
		if v, ok := req.Vars["ts"]; ok {
			ctx.ts = v
		}
	}

	return ctx
}

func (c *docCtx) lookup(key string) (string, bool) {
	if len(c.userVars) > 0 {
		if v, ok := c.userVars[key]; ok {
			c.usedKeys[key] = true
			return v, true
		}
	}
	switch key {
	case "id":
		return c.docID, true
	case "module":
		return c.module, true
	case "cluster":
		return c.cluster, true
	case "rev":
		return c.rev, true
	case "page":
		return strconv.Itoa(c.page), true
	case "pages":
		return strconv.Itoa(c.pages), true
	case "ref_id":
		return c.refID, true
	case "ref_path":
		return c.refPath, true
	case "hostname":
		return c.hostname, true
	case "user":
		return c.user, true
	case "password":
		return c.password, true
	case "canary":
		return c.canary, true
	case "ts":
		return c.ts, true
	case "ip":
		return c.ip, true
	case "uuid":
		return c.uuid, true
	default:
		return "", false
	}
}

func (c *docCtx) writeEscaped(dst *bytes.Buffer, val string) {
	switch c.kind {
	case KindHTML:
		dst.WriteString(html.EscapeString(val))
	case KindJSON:
		writeJSONEscaped(dst, val)
	case KindSQL:
		if strings.ContainsAny(val, "'\n\r") {
			r := strings.ReplaceAll(val, "'", "''")
			r = strings.ReplaceAll(r, "\r\n", " ")
			r = strings.ReplaceAll(r, "\n", " ")
			dst.WriteString(r)
		} else {
			dst.WriteString(val)
		}
	default:
		dst.WriteString(val)
	}
}

func writeJSONEscaped(dst *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			dst.WriteString(`\"`)
		case '\\':
			dst.WriteString(`\\`)
		case '\n':
			dst.WriteString(`\n`)
		case '\r':
			dst.WriteString(`\r`)
		case '\t':
			dst.WriteString(`\t`)
		default:
			if c < 0x20 {
				fmt.Fprintf(dst, `\u%04x`, c)
			} else {
				dst.WriteByte(c)
			}
		}
	}
}

func yamlQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func gcd(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func pickCoprimeStride(n int, rng *rand.Rand) int {
	if n <= 1 {
		return 1
	}
	start := 1 + rng.IntN(n-1)
	for i := 0; i < n; i++ {
		cand := (start + i) % n
		if cand == 0 {
			cand = 1
		}
		if gcd(cand, n) == 1 {
			return cand
		}
	}
	return 1
}

func (e *Engine) estimateTokens(byteLen int) TokenCounts {
	if byteLen <= 0 {
		return TokenCounts{}
	}
	o := int64((byteLen + 2) / 3)
	if o < 1 {
		o = 1
	}
	return TokenCounts{
		O200k:  o,
		Claude: int64(float64(o) * e.claudeRatio),
		SP:     int64(float64(o) * e.spRatio),
	}
}

// Generate deterministically builds a document matching req.
func (e *Engine) Generate(req GenRequest) Doc {
	kind := normalizeKind(req.Kind)
	blocks := e.byKind[kind]
	if len(blocks) == 0 {
		kind = KindText
		blocks = e.byKind[kind]
	}

	target := req.TargetBytes
	if target <= 0 {
		target = defaultTargetBytes(kind)
	}

	rng := e.seeder.Rand(req.Protocol, req.Resource)
	ctx := e.buildDocCtx(req, kind, rng)

	// Bounds kept well inside ±10% of target.
	maxLen := target + (target*7)/100
	minLen := target - (target*6)/100
	if minLen < 0 {
		minLen = 0
	}

	header := buildHeader(&ctx)
	footer := buildFooter(&ctx)

	var buf bytes.Buffer
	buf.Grow(maxLen + 256)
	buf.Write(header)
	ctx.extraBytes += len(header) + len(footer)

	var tokens TokenCounts
	n := len(blocks)
	startIdx := rng.IntN(n)
	stride := pickCoprimeStride(n, rng)
	smallIdxs := e.smallOrder[kind]

	// Reserve rough space for any unused req.Vars that may need injecting.
	varsReserve := 0
	if len(req.Vars) > 0 {
		for k, v := range req.Vars {
			varsReserve += len(k) + len(v) + 24
		}
		varsReserve += 64
	}

	// contentLimit leaves room for footer + varsReserve while respecting maxLen.
	blockTarget := target - len(footer) - varsReserve
	if blockTarget < len(header) {
		blockTarget = len(header)
	}
	blockMax := maxLen - len(footer) - varsReserve
	if blockMax < len(header) {
		blockMax = maxLen - len(footer)
	}

	var scratch bytes.Buffer
	scratch.Grow(1536)

	emitted := 0
	maxIter := (target/200 + 24)
	for i := 0; i < maxIter && buf.Len() < blockTarget; i++ {
		idx := (startIdx + i*stride) % n
		b := &blocks[idx]

		rem := blockMax - buf.Len()
		if rem <= 16 {
			break
		}

		// If the candidate block looks too large, look for the largest fitting small block.
		if b.rawLen > rem {
			found := -1
			for j := len(smallIdxs) - 1; j >= 0; j-- {
				cand := smallIdxs[j]
				if blocks[cand].rawLen+48 <= rem {
					found = cand
					break
				}
			}
			if found < 0 {
				break
			}
			b = &blocks[found]
		}

		scratch.Reset()
		renderBlock(&scratch, b, &ctx, emitted)
		if buf.Len()+scratch.Len() > blockMax {
			break
		}

		buf.Write(scratch.Bytes())
		tokens.Add(b.tokens)
		if delta := scratch.Len() - b.rawLen; delta > 0 {
			ctx.extraBytes += delta
		}
		emitted++
	}

	// Emit any req.Vars keys that were not substituted into any selected block.
	extraVars := buildUnusedVars(&ctx)
	if len(extraVars) > 0 {
		ctx.extraBytes += len(extraVars)
	}

	// Recompute effective bounds with exact footer and extraVars lengths.
	tailSeq := 0
	// Close entries container and open tail/metadata before footer when structured.
	buf.Write(buildMidSection(&ctx, extraVars))

	// Check if we need fine-grained filler lines to stay within ±10% of target.
	midCloseLen := len(footer)
	fillerMax := maxLen - midCloseLen
	fillerMin := minLen - midCloseLen
	desired := target - midCloseLen

	if buf.Len() < fillerMin && buf.Len() < fillerMax {
		openTail, closeTail := tailWrappers(&ctx)
		if len(openTail)+len(closeTail) < fillerMax-buf.Len() {
			buf.Write(openTail)
			ctx.extraBytes += len(openTail) + len(closeTail)
			effMax := fillerMax - len(closeTail)
			effMin := desired - len(closeTail)
			for buf.Len() < effMin && tailSeq < 2000 {
				scratch.Reset()
				writeFillerItem(&scratch, &ctx, tailSeq, rng)
				if buf.Len()+scratch.Len() > effMax {
					break
				}
				buf.Write(scratch.Bytes())
				ctx.extraBytes += scratch.Len()
				tailSeq++
			}
			buf.Write(closeTail)
		}
	} else {
		buf.Write(buildEmptyTail(&ctx))
	}

	buf.Write(footer)

	tokens.Add(e.estimateTokens(ctx.extraBytes))

	return Doc{
		Body:     buf.Bytes(),
		Tokens:   tokens,
		Template: "cfg_" + string(kind) + "_v1",
		Links:    ctx.links,
	}
}

func renderBlock(dst *bytes.Buffer, b *compiledBlock, ctx *docCtx, seq int) {
	switch ctx.kind {
	case KindHTML:
		for _, seg := range b.segs {
			if len(seg.lit) > 0 {
				dst.Write(seg.lit)
				continue
			}
			if v, ok := ctx.lookup(seg.ph); ok {
				ctx.writeEscaped(dst, v)
			} else {
				dst.WriteString("{{")
				dst.WriteString(seg.ph)
				dst.WriteString("}}")
			}
		}
		dst.WriteByte('\n')

	case KindJSON:
		if seq > 0 {
			dst.WriteString(",\n")
		}
		for _, seg := range b.segs {
			if len(seg.lit) > 0 {
				dst.Write(seg.lit)
				continue
			}
			if v, ok := ctx.lookup(seg.ph); ok {
				ctx.writeEscaped(dst, v)
			} else {
				dst.WriteString("{{")
				dst.WriteString(seg.ph)
				dst.WriteString("}}")
			}
		}

	case KindYAML:
		fmt.Fprintf(dst, "  - id: %s\n    category: %s\n    spec:\n", b.id, b.category)
		var inner bytes.Buffer
		inner.Grow(b.rawLen + 64)
		for _, seg := range b.segs {
			if len(seg.lit) > 0 {
				inner.Write(seg.lit)
				continue
			}
			if v, ok := ctx.lookup(seg.ph); ok {
				// Indent multiline values so YAML remains valid.
				if strings.ContainsAny(v, "\n:#{}[],&*!|>'\"%@`") {
					inner.WriteString(yamlQuote(v))
				} else {
					inner.WriteString(v)
				}
			} else {
				inner.WriteString("{{")
				inner.WriteString(seg.ph)
				inner.WriteString("}}")
			}
		}
		// Indent each line by 6 spaces under "    spec:".
		raw := inner.String()
		lines := strings.Split(raw, "\n")
		for _, ln := range lines {
			dst.WriteString("      ")
			dst.WriteString(ln)
			dst.WriteByte('\n')
		}

	case KindMarkdown:
		for _, seg := range b.segs {
			if len(seg.lit) > 0 {
				dst.Write(seg.lit)
				continue
			}
			if v, ok := ctx.lookup(seg.ph); ok {
				dst.WriteString(v)
			} else {
				dst.WriteString("{{")
				dst.WriteString(seg.ph)
				dst.WriteString("}}")
			}
		}
		dst.WriteString("\n\n")

	default: // log, config, text, sql, netcli
		for _, seg := range b.segs {
			if len(seg.lit) > 0 {
				dst.Write(seg.lit)
				continue
			}
			if v, ok := ctx.lookup(seg.ph); ok {
				ctx.writeEscaped(dst, v)
			} else {
				dst.WriteString("{{")
				dst.WriteString(seg.ph)
				dst.WriteString("}}")
			}
		}
		dst.WriteByte('\n')
		if ctx.kind == KindConfig || ctx.kind == KindSQL || ctx.kind == KindNetCLI {
			dst.WriteByte('\n')
		}
	}
}

func buildHeader(c *docCtx) []byte {
	var b bytes.Buffer
	switch c.kind {
	case KindHTML:
		fmt.Fprintf(&b,
			"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex,nofollow,noarchive\"><title>%s | %s (Rev %s)</title></head><body><header><h1>%s — %s</h1><p>ID: <code>%s</code> | Strona %d z %d | Host: <code>%s</code></p></header><main>\n",
			html.EscapeString(c.module), html.EscapeString(c.docID), html.EscapeString(c.rev),
			html.EscapeString(c.module), html.EscapeString(c.cluster),
			html.EscapeString(c.docID), c.page, c.pages, html.EscapeString(c.hostname))

	case KindJSON:
		b.WriteString(`{"schema_version":"3.2","doc_id":"`)
		writeJSONEscaped(&b, c.docID)
		b.WriteString(`","module":"`)
		writeJSONEscaped(&b, c.module)
		b.WriteString(`","revision":"`)
		writeJSONEscaped(&b, c.rev)
		fmt.Fprintf(&b, `","page":%d,"total_pages":%d,"next_cursor":"%s","next_url":"`, c.page, c.pages, c.cursor)
		writeJSONEscaped(&b, c.refPath)
		b.WriteString(`","related_resources":[`)
		for i, l := range c.links {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteByte('"')
			writeJSONEscaped(&b, l)
			b.WriteByte('"')
		}
		b.WriteString(`],"entries":[` + "\n")

	case KindYAML:
		fmt.Fprintf(&b, "schema_version: \"3.2\"\ndoc_id: %s\nmodule: %s\nrevision: %s\nhostname: %s\npagination:\n  label: \"Strona %d z %d\"\n  page: %d\n  total_pages: %d\n  next_cursor: %s\nlinks:\n",
			yamlQuote(c.docID), yamlQuote(c.module), yamlQuote(c.rev), yamlQuote(c.hostname),
			c.page, c.pages, c.page, c.pages, yamlQuote(c.cursor))
		for _, l := range c.links {
			fmt.Fprintf(&b, "  - %s\n", yamlQuote(l))
		}
		b.WriteString("sections:\n")

	case KindMarkdown:
		fmt.Fprintf(&b, "# Internal Technical Ledger: `%s` (`%s`)\n\n> **Strona %d z %d** | Rev `%s` | Cluster `%s` | Host `%s` | Ref: [%s](%s)\n\n",
			c.module, c.docID, c.page, c.pages, c.rev, c.cluster, c.hostname, c.refID, c.refPath)

	case KindSQL:
		fmt.Fprintf(&b, "-- PostgreSQL Ledger Dump | doc_id=%s | module=%s | rev=%s\n-- Strona %d z %d | host=%s | ref=%s\n-- %s\n\n",
			c.docID, c.module, c.rev, c.page, c.pages, c.hostname, c.refID, c.refPath)

	case KindNetCLI:
		fmt.Fprintf(&b, "%s# show tech-support detail\n! Doc-ID: %s | Strona %d z %d | Rev: %s\n! Ref: %s\n!\n",
			c.hostname, c.docID, c.page, c.pages, c.rev, c.refPath)

	case KindConfig:
		fmt.Fprintf(&b, "# Configuration Bundle %s (module=%s rev=%s)\n# Strona %d z %d | host=%s | ref=%s\n\n",
			c.docID, c.module, c.rev, c.page, c.pages, c.hostname, c.refPath)

	case KindLog:
		fmt.Fprintf(&b, "# log_stream doc_id=%s module=%s rev=%s host=%s page=%d/%d ref=%s\n",
			c.docID, c.module, c.rev, c.hostname, c.page, c.pages, c.refPath)

	default: // KindText
		fmt.Fprintf(&b, "=== %s | %s | REV %s | STRONA %d Z %d ===\nHOST=%s CLUSTER=%s REF=%s\n\n",
			strings.ToUpper(c.module), c.docID, c.rev, c.page, c.pages, c.hostname, c.cluster, c.refPath)
	}
	return b.Bytes()
}

func buildUnusedVars(c *docCtx) []byte {
	if len(c.userVars) == 0 {
		return nil
	}
	var keys []string
	for k := range c.userVars {
		if !c.usedKeys[k] {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)

	var b bytes.Buffer
	switch c.kind {
	case KindHTML:
		b.WriteString(`<section id="meta-vars"><h3>Runtime Attributes</h3><table><tbody>`)
		for _, k := range keys {
			fmt.Fprintf(&b, "<tr><td><code>%s</code></td><td><code>%s</code></td></tr>",
				html.EscapeString(k), html.EscapeString(c.userVars[k]))
		}
		b.WriteString("</tbody></table></section>\n")
	case KindJSON:
		b.WriteString(`"vars":{`)
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteByte('"')
			writeJSONEscaped(&b, k)
			b.WriteString(`":"`)
			writeJSONEscaped(&b, c.userVars[k])
			b.WriteByte('"')
		}
		b.WriteByte('}')
	case KindYAML:
		b.WriteString("metadata:\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "  %s: %s\n", yamlQuote(k), yamlQuote(c.userVars[k]))
		}
	case KindMarkdown:
		b.WriteString("## Runtime Attributes\n\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "- `%s`: `%s`\n", k, c.userVars[k])
		}
		b.WriteByte('\n')
	case KindSQL:
		b.WriteString("-- runtime_attributes\n")
		for _, k := range keys {
			val := strings.ReplaceAll(c.userVars[k], "\n", " ")
			fmt.Fprintf(&b, "-- %s=%s\n", k, val)
		}
		b.WriteByte('\n')
	case KindNetCLI:
		b.WriteString("!\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "! attr %s %s\n", k, strings.ReplaceAll(c.userVars[k], "\n", " "))
		}
		b.WriteString("!\n")
	case KindConfig:
		for _, k := range keys {
			fmt.Fprintf(&b, "%s = %s\n", k, strings.ReplaceAll(c.userVars[k], "\n", " "))
		}
		b.WriteByte('\n')
	case KindLog:
		fmt.Fprintf(&b, "%s level=INFO msg=\"attrs\"", c.ts)
		for _, k := range keys {
			fmt.Fprintf(&b, " %s=%q", k, c.userVars[k])
		}
		b.WriteByte('\n')
	default:
		for _, k := range keys {
			fmt.Fprintf(&b, "%s=%s\n", k, strings.ReplaceAll(c.userVars[k], "\n", " "))
		}
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func buildMidSection(c *docCtx, extraVars []byte) []byte {
	var b bytes.Buffer
	switch c.kind {
	case KindJSON:
		b.WriteString("\n]")
		if len(extraVars) > 0 {
			b.WriteByte(',')
			b.Write(extraVars)
		}
	default:
		if len(extraVars) > 0 {
			b.Write(extraVars)
		}
	}
	return b.Bytes()
}

func tailWrappers(c *docCtx) (open, close []byte) {
	switch c.kind {
	case KindHTML:
		return []byte(`<section id="telemetry-rows"><table><thead><tr><th>seq</th><th>metric</th><th>value</th><th>node</th></tr></thead><tbody>`), []byte("</tbody></table></section>\n")
	case KindJSON:
		return []byte(`,"records":[`), []byte("]")
	case KindYAML:
		return []byte("records:\n"), nil
	case KindMarkdown:
		return []byte("## Telemetry Samples\n\n| seq | metric | value | host |\n| :--- | :--- | :--- | :--- |\n"), []byte("\n")
	default:
		return nil, nil
	}
}

func buildEmptyTail(c *docCtx) []byte {
	return nil
}

func writeFillerItem(dst *bytes.Buffer, c *docCtx, seq int, rng *rand.Rand) {
	m := metricNames[seq%len(metricNames)]
	val := rng.IntN(9900) + 10
	hexTag := fmt.Sprintf("0x%04x", rng.Uint32()&0xffff)

	switch c.kind {
	case KindHTML:
		fmt.Fprintf(dst, "<tr><td>%d</td><td><code>%s_%s</code></td><td>%d</td><td><code>%s</code></td></tr>\n", seq, m, hexTag, val, html.EscapeString(c.hostname))
	case KindJSON:
		if seq > 0 {
			dst.WriteByte(',')
		}
		fmt.Fprintf(dst, `{"seq":%d,"metric":"%s","tag":"%s","val":%d}`, seq, m, hexTag, val)
	case KindYAML:
		fmt.Fprintf(dst, "  - {seq: %d, metric: %s, tag: %s, val: %d}\n", seq, m, hexTag, val)
	case KindMarkdown:
		fmt.Fprintf(dst, "| %d | `%s_%s` | `%d` | `%s` |\n", seq, m, hexTag, val, c.hostname)
	case KindSQL:
		fmt.Fprintf(dst, "-- sample seq=%d metric=%s tag=%s val=%d host=%s\n", seq, m, hexTag, val, c.hostname)
	case KindNetCLI:
		fmt.Fprintf(dst, "! metric %s seq=%d tag=%s value=%d host=%s\n", m, seq, hexTag, val, c.hostname)
	case KindConfig:
		fmt.Fprintf(dst, "# metric.%s.%s = %d\n", m, hexTag, val)
	case KindLog:
		fmt.Fprintf(dst, "%s level=INFO svc=%s host=%s seq=%d metric=%s tag=%s val=%d\n", c.ts, c.module, c.hostname, seq, m, hexTag, val)
	default:
		fmt.Fprintf(dst, "METRIC seq=%d name=%s tag=%s val=%d host=%s\n", seq, m, hexTag, val, c.hostname)
	}
}

func buildFooter(c *docCtx) []byte {
	var b bytes.Buffer
	switch c.kind {
	case KindHTML:
		b.WriteString(`<nav aria-hidden="true" tabindex="-1"><ul>`)
		for i, l := range c.links {
			fmt.Fprintf(&b, `<li><a href="%s" rel="nofollow">rev-%s-ref-%d</a></li>`, html.EscapeString(l), html.EscapeString(c.rev), i+1)
		}
		fmt.Fprintf(&b, "</ul></nav></main><footer><p>Strona %d z %d | Next: <a href=\"%s\" rel=\"nofollow\">%s</a></p></footer></body></html>\n",
			c.page, c.pages, html.EscapeString(c.refPath), html.EscapeString(c.refID))

	case KindJSON:
		b.WriteString("}\n")

	case KindYAML:
		fmt.Fprintf(&b, "checksum: \"sha256:%s\"\n", c.cursor)

	case KindMarkdown:
		b.WriteString("---\n\n### Related Revisions\n\n")
		for i, l := range c.links {
			fmt.Fprintf(&b, "- [Revision %s Link %d](%s)\n", c.rev, i+1, l)
		}
		fmt.Fprintf(&b, "\n*Strona %d z %d*\n", c.page, c.pages)

	case KindSQL:
		fmt.Fprintf(&b, "-- END %s | Strona %d z %d | next=%s\n", c.docID, c.page, c.pages, c.refPath)

	case KindNetCLI:
		fmt.Fprintf(&b, "! --More-- Strona %d z %d | next=%s\n%s#\n", c.page, c.pages, c.refPath, c.hostname)

	case KindConfig:
		fmt.Fprintf(&b, "# EOF %s | Strona %d z %d | next=%s\n", c.docID, c.page, c.pages, c.refPath)

	case KindLog:
		fmt.Fprintf(&b, "# eof doc_id=%s page=%d/%d next=%s\n", c.docID, c.page, c.pages, c.refPath)

	default:
		fmt.Fprintf(&b, "=== END %s | STRONA %d Z %d | NEXT=%s ===\n", c.docID, c.page, c.pages, c.refPath)
	}
	return b.Bytes()
}
