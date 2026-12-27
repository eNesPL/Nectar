package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

var sensitiveQueryKeys = map[string]struct{}{
	"access_token": {}, "api_key": {}, "apikey": {}, "auth": {}, "authorization": {},
	"code": {}, "credential": {}, "credentials": {}, "key": {}, "password": {},
	"client_secret": {}, "refresh_token": {}, "jwt": {}, "api-key": {},
	"access-token": {}, "client-secret": {}, "refresh-token": {},
	"passwd": {}, "secret": {}, "session": {}, "signature": {}, "token": {},
}

// safeResearchHeaders are non-credential headers captured verbatim (truncated) for bot/agent research.
var safeResearchHeaders = map[string]string{
	"Accept-Language":           "accept_language",
	"Accept-Encoding":           "accept_encoding",
	"Connection":                "connection",
	"Cache-Control":             "cache_control",
	"Pragma":                    "pragma",
	"DNT":                       "dnt",
	"Upgrade-Insecure-Requests": "upgrade_insecure_requests",
	"Upgrade":                   "upgrade",
	"Expect":                    "expect",
	"Range":                     "range",
	"If-None-Match":             "if_none_match",
	"If-Modified-Since":         "if_modified_since",
	"X-Requested-With":          "x_requested_with",
	"X-Real-IP":                 "x_real_ip",
	"Forwarded":                 "forwarded",
	"Via":                       "via",
	"Sec-Fetch-Dest":            "sec_fetch_dest",
	"Sec-Fetch-Mode":            "sec_fetch_mode",
	"Sec-Fetch-Site":            "sec_fetch_site",
	"Sec-Fetch-User":            "sec_fetch_user",
	"Sec-CH-UA":                 "sec_ch_ua",
	"Sec-CH-UA-Mobile":          "sec_ch_ua_mobile",
	"Sec-CH-UA-Platform":        "sec_ch_ua_platform",
	"Content-Encoding":          "content_encoding",
}

// ShortSHA256 returns the first 16 hex chars of SHA-256(s), useful for clustering identical prompts/payloads.
func ShortSHA256(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// TruncateValue caps value at max bytes, appending "[TRUNCATED]" if shortened.
func TruncateValue(value string, max int) string {
	if max <= 0 || len(value) <= max {
		return value
	}
	return value[:max] + "[TRUNCATED]"
}

// IsSensitiveName reports whether a header, query parameter, or env var name looks credential-bearing.
func IsSensitiveName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if _, ok := sensitiveQueryKeys[lower]; ok {
		return true
	}
	return strings.Contains(lower, "password") ||
		strings.Contains(lower, "passwd") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "token") ||
		strings.Contains(lower, "api_key") ||
		strings.Contains(lower, "api-key") ||
		strings.Contains(lower, "apikey") ||
		strings.Contains(lower, "authorization") ||
		strings.Contains(lower, "cookie") ||
		strings.Contains(lower, "credential") ||
		strings.Contains(lower, "private_key")
}

// RedactRawQuery redacts query parameter values whose names look like secrets.
func RedactRawQuery(raw string) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		key := part
		if eq := strings.IndexByte(key, '='); eq >= 0 {
			key = key[:eq]
		}
		decoded, err := url.QueryUnescape(key)
		if err == nil {
			key = decoded
		}
		if IsSensitiveName(key) {
			parts[i] = key + "=[REDACTED]"
		}
	}
	out := strings.Join(parts, "&")
	if len(out) > 4096 {
		out = out[:4096] + "[TRUNCATED]"
	}
	return out
}

// RedactURLQuery redacts sensitive query parameters inside a full URL (e.g. Referer).
func RedactURLQuery(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.RawQuery == "" {
		return raw
	}
	parsed.RawQuery = RedactRawQuery(parsed.RawQuery)
	return parsed.String()
}

// HTTPRequestFields extracts safe, redacted, research-grade HTTP request metadata for telemetry events.
// Authorization, Cookie, and Set-Cookie header VALUES are intentionally never recorded; only presence
// flags, auth scheme name, and cookie names are captured for fingerprinting.
func HTTPRequestFields(r *http.Request, reqPath, ja4, ja4h string, extra ...map[string]any) map[string]any {
	if r == nil {
		fields := map[string]any{}
		if reqPath != "" {
			fields["path"] = TruncateValue(reqPath, 4096)
			fields["url"] = TruncateValue(reqPath, 8192)
		}
		for _, values := range extra {
			for key, value := range values {
				fields[key] = value
			}
		}
		return fields
	}

	if reqPath == "" && r.URL != nil {
		reqPath = r.URL.Path
	}

	fields := map[string]any{
		"method":       r.Method,
		"path":         TruncateValue(reqPath, 4096),
		"host":         TruncateValue(r.Host, 512),
		"user_agent":   TruncateValue(r.UserAgent(), 1024),
		"referer":      TruncateValue(RedactURLQuery(r.Referer()), 2048),
		"accept":       TruncateValue(r.Header.Get("Accept"), 512),
		"content_type": TruncateValue(r.Header.Get("Content-Type"), 256),
		"ja4":          ja4,
		"ja4h":         ja4h,
	}
	if r.URL != nil && r.URL.RawQuery != "" {
		redacted := RedactRawQuery(r.URL.RawQuery)
		fields["query"] = redacted
		fields["url"] = TruncateValue(reqPath+"?"+redacted, 8192)
		paramNames := extractQueryParamNames(r.URL.RawQuery)
		if len(paramNames) > 0 {
			fields["query_params"] = paramNames
		}
	} else {
		fields["url"] = TruncateValue(reqPath, 8192)
	}
	if r.RequestURI != "" {
		if strings.Contains(r.RequestURI, "..") || strings.Contains(strings.ToLower(r.RequestURI), "%2e%2e") {
			fields["path_traversal_flag"] = true
		}
	}
	if r.ContentLength >= 0 {
		fields["request_content_length"] = r.ContentLength
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		fields["origin"] = TruncateValue(origin, 512)
	}
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		fields["x_forwarded_for"] = TruncateValue(fwd, 256)
	}
	if r.Proto != "" {
		fields["http_proto"] = r.Proto
	}

	// Capture safe non-credential headers for scraper / AI-agent / client fingerprinting.
	safeHeaders := make(map[string]string)
	for hdr, key := range safeResearchHeaders {
		if val := strings.TrimSpace(r.Header.Get(hdr)); val != "" {
			safeHeaders[key] = TruncateValue(val, 512)
		}
	}
	if len(safeHeaders) > 0 {
		fields["headers"] = safeHeaders
	}

	// Record sorted header names (fingerprint signal) without leaking secret values.
	if len(r.Header) > 0 {
		names := make([]string, 0, len(r.Header))
		for k := range r.Header {
			names = append(names, strings.ToLower(k))
		}
		sort.Strings(names)
		if len(names) > 64 {
			names = names[:64]
		}
		fields["header_names"] = names
	}

	// Presence flags only for sensitive auth headers (never values).
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		fields["has_authorization"] = true
		if sp := strings.IndexByte(auth, ' '); sp > 0 {
			fields["auth_scheme"] = TruncateValue(strings.ToLower(auth[:sp]), 32)
		}
	}
	if r.Header.Get("X-API-Key") != "" || r.Header.Get("OpenAI-API-Key") != "" || r.Header.Get("X-Vault-Token") != "" {
		fields["has_api_key_header"] = true
	}
	if rawCookie := r.Header.Get("Cookie"); rawCookie != "" {
		fields["has_cookie"] = true
		cnames := extractCookieNames(rawCookie)
		if len(cnames) > 0 {
			fields["cookie_names"] = cnames
		}
	}

	for _, values := range extra {
		for key, value := range values {
			fields[key] = value
		}
	}
	return fields
}

func extractQueryParamNames(raw string) []string {
	parts := strings.Split(raw, "&")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		key := part
		if eq := strings.IndexByte(key, '='); eq >= 0 {
			key = key[:eq]
		}
		if decoded, err := url.QueryUnescape(key); err == nil {
			key = decoded
		}
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, TruncateValue(key, 64))
		if len(out) >= 32 {
			break
		}
	}
	return out
}

func extractCookieNames(raw string) []string {
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if eq := strings.IndexByte(p, '='); eq > 0 {
			out = append(out, TruncateValue(strings.TrimSpace(p[:eq]), 64))
		}
		if len(out) >= 32 {
			break
		}
	}
	return out
}
