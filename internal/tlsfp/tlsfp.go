package tlsfp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01

	extServerName          = 0x0000
	extSignatureAlgorithms = 0x000d
	extALPN                = 0x0010
	extSupportedVersions   = 0x002b

	tlsRecordHeaderLen = 5
	maxRecordLen       = 16384 + 2048 // RFC 5246/8446 upper bound with headroom
	maxPeekBytes       = 32768
	defaultPeekTimeout = 2 * time.Second

	emptyHash12 = "000000000000"
)

var (
	// ErrInvalidClientHello is returned when input bytes do not contain a valid TLS ClientHello.
	ErrInvalidClientHello = errors.New("tlsfp: invalid client hello")
)

type ctxKey struct{}

// ContextWithJA4 stores a JA4 fingerprint in ctx.
func ContextWithJA4(ctx context.Context, ja4 string) context.Context {
	return context.WithValue(ctx, ctxKey{}, ja4)
}

// FromContext retrieves a JA4 fingerprint previously stored via ContextWithJA4.
func FromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxKey{}).(string)
	return v
}

// ConnContext is an http.Server.ConnContext helper that attaches the connection's JA4 fingerprint.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if ja4 := FromConn(c); ja4 != "" {
		return ContextWithJA4(ctx, ja4)
	}
	return ctx
}

// isGREASE reports whether v is a TLS GREASE value per RFC 8701.
func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func tlsVersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	default:
		return "00"
	}
}

func hash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func formatHex16(v uint16) string {
	return fmt.Sprintf("%04x", v)
}

func formatCount99(n int) string {
	if n > 99 {
		n = 99
	}
	if n < 0 {
		n = 0
	}
	return fmt.Sprintf("%02d", n)
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func formatALPN(proto []byte) string {
	if len(proto) == 0 {
		return "00"
	}
	first := proto[0]
	last := proto[len(proto)-1]
	if isASCIIAlnum(first) && isASCIIAlnum(last) {
		return string([]byte{first, last})
	}
	hx := hex.EncodeToString(proto)
	return string([]byte{hx[0], hx[len(hx)-1]})
}

// extractHandshakeBody extracts the ClientHello handshake payload from either
// one or more TLS handshake records or a raw handshake message.
func extractHandshakeBody(data []byte) ([]byte, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("%w: input too short (%d bytes)", ErrInvalidClientHello, len(data))
	}

	var hs []byte
	if data[0] == tlsContentTypeHandshake {
		if len(data) < tlsRecordHeaderLen {
			return nil, fmt.Errorf("%w: truncated record header", ErrInvalidClientHello)
		}
		// Walk consecutive handshake records if the ClientHello spans multiple records.
		pos := 0
		var assembled []byte
		var expectedTotal int
		for pos+tlsRecordHeaderLen <= len(data) && data[pos] == tlsContentTypeHandshake {
			// Verify plausible TLS major version (0x03 for SSL3.0/TLS1.x).
			if data[pos+1] != 0x03 {
				return nil, fmt.Errorf("%w: unsupported record major version 0x%02x", ErrInvalidClientHello, data[pos+1])
			}
			recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
			if recLen == 0 || pos+tlsRecordHeaderLen+recLen > len(data) {
				return nil, fmt.Errorf("%w: truncated record payload", ErrInvalidClientHello)
			}
			frag := data[pos+tlsRecordHeaderLen : pos+tlsRecordHeaderLen+recLen]
			if assembled == nil && len(frag) >= 4 {
				if frag[0] != tlsHandshakeClientHello {
					return nil, fmt.Errorf("%w: unexpected handshake type 0x%02x", ErrInvalidClientHello, frag[0])
				}
				hsLen := int(frag[1])<<16 | int(frag[2])<<8 | int(frag[3])
				expectedTotal = 4 + hsLen
				if expectedTotal <= len(frag) {
					hs = frag[:expectedTotal]
					break
				}
			}
			assembled = append(assembled, frag...)
			pos += tlsRecordHeaderLen + recLen
			if expectedTotal > 0 && len(assembled) >= expectedTotal {
				hs = assembled[:expectedTotal]
				break
			}
			if expectedTotal == 0 && len(assembled) >= 4 {
				if assembled[0] != tlsHandshakeClientHello {
					return nil, fmt.Errorf("%w: unexpected handshake type 0x%02x", ErrInvalidClientHello, assembled[0])
				}
				hsLen := int(assembled[1])<<16 | int(assembled[2])<<8 | int(assembled[3])
				expectedTotal = 4 + hsLen
				if len(assembled) >= expectedTotal {
					hs = assembled[:expectedTotal]
					break
				}
			}
		}
		if hs == nil {
			return nil, fmt.Errorf("%w: incomplete handshake record", ErrInvalidClientHello)
		}
	} else {
		hs = data
	}

	if len(hs) < 4 {
		return nil, fmt.Errorf("%w: truncated handshake header", ErrInvalidClientHello)
	}
	if hs[0] != tlsHandshakeClientHello {
		return nil, fmt.Errorf("%w: not a ClientHello (type 0x%02x)", ErrInvalidClientHello, hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen > len(hs) {
		return nil, fmt.Errorf("%w: truncated handshake body (need %d, have %d)", ErrInvalidClientHello, 4+hsLen, len(hs))
	}
	return hs[4 : 4+hsLen], nil
}

// ParseClientHello parses a TLS ClientHello record or raw handshake payload and returns its JA4 fingerprint.
func ParseClientHello(data []byte) (string, error) {
	body, err := extractHandshakeBody(data)
	if err != nil {
		return "", err
	}

	pos := 0
	// Legacy version (2 bytes) + Random (32 bytes)
	if len(body) < 34 {
		return "", fmt.Errorf("%w: truncated version/random", ErrInvalidClientHello)
	}
	version := binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 34

	// Session ID
	if pos+1 > len(body) {
		return "", fmt.Errorf("%w: missing session_id length", ErrInvalidClientHello)
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return "", fmt.Errorf("%w: truncated session_id", ErrInvalidClientHello)
	}
	pos += sidLen

	// Cipher Suites
	if pos+2 > len(body) {
		return "", fmt.Errorf("%w: missing cipher_suites length", ErrInvalidClientHello)
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen%2 != 0 || pos+csLen > len(body) {
		return "", fmt.Errorf("%w: invalid cipher_suites length", ErrInvalidClientHello)
	}
	var ciphers []uint16
	for i := 0; i < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(body[pos+i : pos+i+2])
		if !isGREASE(cs) {
			ciphers = append(ciphers, cs)
		}
	}
	pos += csLen

	// Compression Methods
	if pos+1 > len(body) {
		return "", fmt.Errorf("%w: missing compression_methods length", ErrInvalidClientHello)
	}
	compLen := int(body[pos])
	pos++
	if pos+compLen > len(body) {
		return "", fmt.Errorf("%w: truncated compression_methods", ErrInvalidClientHello)
	}
	pos += compLen

	// Extensions (optional)
	sniType := "i"
	alpn := "00"
	var extAllCount int
	var extHashList []uint16
	var sigAlgs []uint16
	var hasSupportedVersions bool
	var maxSupportedVersion uint16

	if pos < len(body) {
		if pos+2 > len(body) {
			return "", fmt.Errorf("%w: truncated extensions length", ErrInvalidClientHello)
		}
		extsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if pos+extsLen > len(body) {
			return "", fmt.Errorf("%w: truncated extensions", ErrInvalidClientHello)
		}
		extsEnd := pos + extsLen
		for pos < extsEnd {
			if pos+4 > extsEnd {
				return "", fmt.Errorf("%w: truncated extension header", ErrInvalidClientHello)
			}
			extType := binary.BigEndian.Uint16(body[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > extsEnd {
				return "", fmt.Errorf("%w: truncated extension data", ErrInvalidClientHello)
			}
			extData := body[pos : pos+extLen]
			pos += extLen

			if isGREASE(extType) {
				continue
			}
			extAllCount++
			if extType != extServerName && extType != extALPN {
				extHashList = append(extHashList, extType)
			}

			switch extType {
			case extServerName:
				if name, ok := parseSNI(extData); ok && name != "" && net.ParseIP(name) == nil {
					sniType = "d"
				}
			case extALPN:
				if proto, ok := parseFirstALPN(extData); ok {
					alpn = formatALPN(proto)
				}
			case extSupportedVersions:
				if v, ok := parseSupportedVersions(extData); ok {
					hasSupportedVersions = true
					if v > maxSupportedVersion {
						maxSupportedVersion = v
					}
				}
			case extSignatureAlgorithms:
				if algs, ok := parseSignatureAlgorithms(extData); ok {
					sigAlgs = algs
				}
			}
		}
	}

	if hasSupportedVersions {
		version = maxSupportedVersion
	}

	ja4A := "t" + tlsVersionCode(version) + sniType + formatCount99(len(ciphers)) + formatCount99(extAllCount) + alpn

	var ja4B string
	if len(ciphers) == 0 {
		ja4B = emptyHash12
	} else {
		sorted := slices.Clone(ciphers)
		slices.Sort(sorted)
		parts := make([]string, len(sorted))
		for i, c := range sorted {
			parts[i] = formatHex16(c)
		}
		ja4B = hash12(strings.Join(parts, ","))
	}

	var ja4C string
	if len(extHashList) == 0 && len(sigAlgs) == 0 {
		ja4C = emptyHash12
	} else {
		sortedExts := slices.Clone(extHashList)
		slices.Sort(sortedExts)
		extParts := make([]string, len(sortedExts))
		for i, e := range sortedExts {
			extParts[i] = formatHex16(e)
		}
		input := strings.Join(extParts, ",")
		if len(sigAlgs) > 0 {
			sigParts := make([]string, len(sigAlgs))
			for i, sa := range sigAlgs {
				sigParts[i] = formatHex16(sa)
			}
			input += "_" + strings.Join(sigParts, ",")
		}
		ja4C = hash12(input)
	}

	return ja4A + "_" + ja4B + "_" + ja4C, nil
}

func parseSNI(data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return "", false
	}
	pos := 2
	end := 2 + listLen
	for pos < end {
		if pos+3 > end {
			return "", false
		}
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return "", false
		}
		if nameType == 0x00 { // host_name
			return string(data[pos : pos+nameLen]), true
		}
		pos += nameLen
	}
	return "", false
}

func parseFirstALPN(data []byte) ([]byte, bool) {
	if len(data) < 3 {
		return nil, false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen == 0 || 2+listLen > len(data) {
		return nil, false
	}
	pLen := int(data[2])
	if pLen == 0 || 3+pLen > 2+listLen {
		return nil, false
	}
	return data[3 : 3+pLen], true
}

func parseSupportedVersions(data []byte) (uint16, bool) {
	if len(data) < 1 {
		return 0, false
	}
	listLen := int(data[0])
	if listLen%2 != 0 || 1+listLen > len(data) {
		return 0, false
	}
	var maxV uint16
	var found bool
	for i := 0; i < listLen; i += 2 {
		v := binary.BigEndian.Uint16(data[1+i : 3+i])
		if isGREASE(v) {
			continue
		}
		if !found || v > maxV {
			maxV = v
			found = true
		}
	}
	return maxV, found
}

func parseSignatureAlgorithms(data []byte) ([]uint16, bool) {
	if len(data) < 2 {
		return nil, false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen%2 != 0 || 2+listLen > len(data) {
		return nil, false
	}
	algs := make([]uint16, 0, listLen/2)
	for i := 0; i < listLen; i += 2 {
		algs = append(algs, binary.BigEndian.Uint16(data[2+i:4+i]))
	}
	return algs, len(algs) > 0
}

// JA4H computes a JA4H HTTP request fingerprint in the form <a>_<b>_<c>.
func JA4H(r *http.Request) string {
	if r == nil {
		return "0000nn000000_" + emptyHash12 + "_" + emptyHash12
	}

	// Method (2 chars lowercase)
	method := strings.ToLower(r.Method)
	switch {
	case len(method) >= 2:
		method = method[:2]
	case len(method) == 1:
		method = method + "0"
	default:
		method = "00"
	}

	// HTTP version (2 chars)
	var ver string
	switch r.ProtoMajor {
	case 1:
		if r.ProtoMinor == 0 {
			ver = "10"
		} else {
			ver = "11"
		}
	case 2:
		ver = "20"
	case 3:
		ver = "30"
	default:
		if r.ProtoMajor > 0 && r.ProtoMajor < 10 && r.ProtoMinor >= 0 && r.ProtoMinor < 10 {
			ver = strconv.Itoa(r.ProtoMajor) + strconv.Itoa(r.ProtoMinor)
		} else {
			ver = "00"
		}
	}

	cookies := r.Cookies()
	hasCookie := len(cookies) > 0 || r.Header.Get("Cookie") != ""
	cookieFlag := "n"
	if hasCookie {
		cookieFlag = "c"
	}

	refererFlag := "n"
	if r.Referer() != "" {
		refererFlag = "r"
	}

	// Header names (sorted lowercase, excluding cookie and referer for deterministic Go map handling).
	headers := make([]string, 0, len(r.Header))
	for name := range r.Header {
		lower := strings.ToLower(name)
		if lower == "cookie" || lower == "referer" {
			continue
		}
		headers = append(headers, lower)
	}
	slices.Sort(headers)

	hdrCount := formatCount99(len(headers))
	lang := formatAcceptLanguage(r.Header.Get("Accept-Language"))

	ja4hA := method + ver + cookieFlag + refererFlag + hdrCount + lang

	ja4hB := emptyHash12
	if len(headers) > 0 {
		ja4hB = hash12(strings.Join(headers, ","))
	}

	ja4hC := emptyHash12
	if len(cookies) > 0 {
		cNames := make([]string, 0, len(cookies))
		for _, c := range cookies {
			cNames = append(cNames, c.Name)
		}
		slices.Sort(cNames)
		ja4hC = hash12(strings.Join(cNames, ","))
	}

	return ja4hA + "_" + ja4hB + "_" + ja4hC
}

func formatAcceptLanguage(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return "0000"
	}
	// Take primary language tag before ',' or ';'.
	if idx := strings.IndexAny(val, ",;"); idx >= 0 {
		val = val[:idx]
	}
	var b strings.Builder
	b.Grow(4)
	for i := 0; i < len(val) && b.Len() < 4; i++ {
		ch := val[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteByte(ch)
		}
	}
	for b.Len() < 4 {
		b.WriteByte('0')
	}
	return b.String()
}

// Listener wraps a TCP listener to peek ClientHello and record JA4 per connection.
type Listener struct {
	ln          net.Listener
	peekTimeout time.Duration
}

// WrapListener wraps ln so accepted connections peek the initial TLS ClientHello
// and expose their JA4 fingerprint via FromConn without consuming bytes from crypto/tls.
func WrapListener(ln net.Listener) *Listener {
	return &Listener{
		ln:          ln,
		peekTimeout: defaultPeekTimeout,
	}
}

// Accept waits for and returns the next connection wrapped for ClientHello peeking.
func (l *Listener) Accept() (net.Conn, error) {
	conn, err := l.ln.Accept()
	if err != nil {
		return nil, err
	}
	timeout := l.peekTimeout
	if timeout <= 0 {
		timeout = defaultPeekTimeout
	}
	return &peekConn{
		Conn:        conn,
		peekTimeout: timeout,
	}, nil
}

// Close closes the underlying listener.
func (l *Listener) Close() error {
	return l.ln.Close()
}

// Addr returns the underlying listener's network address.
func (l *Listener) Addr() net.Addr {
	return l.ln.Addr()
}

// FromConn returns the JA4 fingerprint associated with conn, if any.
// It inspects conn directly and unwraps *tls.Conn (via NetConn) or wrapper connections (via Unwrap).
func FromConn(conn net.Conn) string {
	for conn != nil {
		if j, ok := conn.(interface{ JA4() string }); ok {
			return j.JA4()
		}
		if u, ok := conn.(interface{ NetConn() net.Conn }); ok {
			next := u.NetConn()
			if next == conn {
				break
			}
			conn = next
			continue
		}
		if u, ok := conn.(interface{ Unwrap() net.Conn }); ok {
			next := u.Unwrap()
			if next == conn {
				break
			}
			conn = next
			continue
		}
		break
	}
	return ""
}

type peekConn struct {
	net.Conn
	peekTimeout time.Duration

	mu          sync.Mutex
	peeked      bool
	replay      []byte
	replayOff   int
	peekErr     error
	readDeadln  time.Time
	ja4         atomic.Value // stores string
}

func (c *peekConn) JA4() string {
	v, _ := c.ja4.Load().(string)
	return v
}

func (c *peekConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadln = t
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *peekConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadln = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *peekConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if !c.peeked {
		c.peekLocked()
	}
	if c.replayOff < len(c.replay) {
		n := copy(p, c.replay[c.replayOff:])
		c.replayOff += n
		var err error
		if c.replayOff >= len(c.replay) && c.peekErr != nil {
			err = c.peekErr
			c.peekErr = nil
		}
		c.mu.Unlock()
		return n, err
	}
	if c.peekErr != nil {
		err := c.peekErr
		c.peekErr = nil
		c.mu.Unlock()
		return 0, err
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *peekConn) peekLocked() {
	c.peeked = true

	// Apply a bounded read deadline during peek and restore the caller's deadline afterward.
	origDeadline := c.readDeadln
	deadline := time.Now().Add(c.peekTimeout)
	if !origDeadline.IsZero() && origDeadline.Before(deadline) {
		deadline = origDeadline
	}
	_ = c.Conn.SetReadDeadline(deadline)
	defer func() {
		_ = c.Conn.SetReadDeadline(origDeadline)
	}()

	var buf bytes.Buffer
	hdr := make([]byte, tlsRecordHeaderLen)

	// Read the first TLS record header.
	n, err := io.ReadFull(c.Conn, hdr)
	if n > 0 {
		buf.Write(hdr[:n])
	}
	if err != nil {
		c.replay = buf.Bytes()
		c.peekErr = err
		return
	}
	if hdr[0] != tlsContentTypeHandshake || hdr[1] != 0x03 {
		// Not a TLS handshake; replay verbatim without waiting for more bytes.
		c.replay = buf.Bytes()
		return
	}

	// Read one or more handshake records until the full ClientHello is buffered or capped.
	var hsBytes int
	expectedHS := -1
	for {
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen == 0 || recLen > maxRecordLen || buf.Len()+recLen > maxPeekBytes {
			break
		}
		payload := make([]byte, recLen)
		pn, perr := io.ReadFull(c.Conn, payload)
		if pn > 0 {
			buf.Write(payload[:pn])
		}
		if perr != nil {
			c.peekErr = perr
			break
		}
		if expectedHS < 0 && pn >= 4 && payload[0] == tlsHandshakeClientHello {
			expectedHS = 4 + (int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3]))
		}
		hsBytes += pn
		if expectedHS > 0 && hsBytes >= expectedHS {
			break
		}
		if expectedHS < 0 || buf.Len()+tlsRecordHeaderLen > maxPeekBytes {
			break
		}
		// Read next record header for fragmented ClientHello.
		hn, herr := io.ReadFull(c.Conn, hdr)
		if hn > 0 {
			buf.Write(hdr[:hn])
		}
		if herr != nil {
			c.peekErr = herr
			break
		}
		if hdr[0] != tlsContentTypeHandshake || hdr[1] != 0x03 {
			break
		}
	}

	c.replay = buf.Bytes()
	if ja4, perr := ParseClientHello(c.replay); perr == nil && ja4 != "" {
		c.ja4.Store(ja4)
	}
}
