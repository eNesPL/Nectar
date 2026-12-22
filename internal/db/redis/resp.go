package redis

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	// MaxBulkSize caps individual RESP bulk strings at 1 MB to prevent OOM.
	MaxBulkSize = 1 << 20
	// MaxArrayLen caps RESP array elements and inline arguments at 1024.
	MaxArrayLen = 1024
	// MaxLineLen caps a single RESP header or inline command line at 64 KB.
	MaxLineLen = 64 * 1024
	// MaxCommandBytes caps cumulative bulk payload memory across one command at 4 MB.
	MaxCommandBytes = 4 << 20

	maxBlankLines = 16
)

var (
	// ErrLineTooLong is returned when a protocol line exceeds MaxLineLen.
	ErrLineTooLong = errors.New("redis: protocol line exceeds limit")
	// ErrBulkTooLong is returned when a bulk string exceeds MaxBulkSize.
	ErrBulkTooLong = errors.New("redis: bulk string exceeds limit")
	// ErrArrayTooLong is returned when an array length exceeds MaxArrayLen.
	ErrArrayTooLong = errors.New("redis: multibulk length exceeds limit")
	// ErrCommandTooLarge is returned when cumulative arguments exceed MaxCommandBytes.
	ErrCommandTooLarge = errors.New("redis: command payload exceeds limit")
	// ErrProtocol is returned for malformed RESP or inline frames.
	ErrProtocol = errors.New("redis: protocol error")
)

// ParseCommand reads a single Redis command in RESP2/RESP3 multibulk format
// or inline text format (e.g. "PING\r\n") with strict anti-OOM limits.
// It never panics on arbitrary input.
func ParseCommand(r *bufio.Reader) ([]string, error) {
	if r == nil {
		return nil, ErrProtocol
	}

	for blanks := 0; blanks < maxBlankLines; blanks++ {
		line, err := readLineLimited(r, MaxLineLen)
		if err != nil {
			return nil, err
		}
		if len(line) == 0 {
			continue
		}

		switch line[0] {
		case '*':
			return parseMultibulk(r, line[1:])
		case '$':
			return nil, fmt.Errorf("%w: unexpected bulk string prefix", ErrProtocol)
		default:
			return parseInline(line)
		}
	}
	return nil, fmt.Errorf("%w: too many empty lines", ErrProtocol)
}

func parseMultibulk(r *bufio.Reader, countBytes []byte) ([]string, error) {
	if len(countBytes) == 0 {
		return nil, fmt.Errorf("%w: missing multibulk length", ErrProtocol)
	}
	count, err := parseStrictInt(countBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid multibulk length", ErrProtocol)
	}
	if count < 0 || count > MaxArrayLen {
		return nil, fmt.Errorf("%w: %d", ErrArrayTooLong, count)
	}
	if count == 0 {
		return []string{}, nil
	}

	args := make([]string, 0, count)
	var totalBytes int64

	for i := int64(0); i < count; i++ {
		hdr, err := readLineLimited(r, MaxLineLen)
		if err != nil {
			return nil, err
		}
		if len(hdr) < 2 || hdr[0] != '$' {
			return nil, fmt.Errorf("%w: expected '$', got malformed element header", ErrProtocol)
		}
		n, err := parseStrictInt(hdr[1:])
		if err != nil {
			return nil, fmt.Errorf("%w: invalid bulk length", ErrProtocol)
		}
		if n < 0 {
			return nil, fmt.Errorf("%w: negative bulk length %d", ErrProtocol, n)
		}
		if n > MaxBulkSize {
			return nil, fmt.Errorf("%w: %d", ErrBulkTooLong, n)
		}
		totalBytes += n
		if totalBytes > MaxCommandBytes {
			return nil, fmt.Errorf("%w: %d", ErrCommandTooLarge, totalBytes)
		}

		buf := make([]byte, int(n))
		if n > 0 {
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, err
			}
		}
		var crlf [2]byte
		if _, err := io.ReadFull(r, crlf[:]); err != nil {
			return nil, err
		}
		if crlf[0] != '\r' || crlf[1] != '\n' {
			return nil, fmt.Errorf("%w: bulk string missing CRLF terminator", ErrProtocol)
		}
		args = append(args, string(buf))
	}
	return args, nil
}

func parseInline(line []byte) ([]string, error) {
	var args []string
	var cur bytes.Buffer
	var quote byte
	inArg := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(line) {
				i++
				switch line[i] {
				case 'n':
					cur.WriteByte('\n')
				case 'r':
					cur.WriteByte('\r')
				case 't':
					cur.WriteByte('\t')
				case 'b':
					cur.WriteByte('\b')
				case 'a':
					cur.WriteByte('\a')
				default:
					cur.WriteByte(line[i])
				}
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}

		if c == ' ' || c == '\t' {
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
				if len(args) > MaxArrayLen {
					return nil, fmt.Errorf("%w: inline args exceed %d", ErrArrayTooLong, MaxArrayLen)
				}
			}
			continue
		}

		if !inArg {
			inArg = true
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		cur.WriteByte(c)
	}

	if quote != 0 {
		return nil, fmt.Errorf("%w: unbalanced quotes in request", ErrProtocol)
	}
	if inArg {
		args = append(args, cur.String())
		if len(args) > MaxArrayLen {
			return nil, fmt.Errorf("%w: inline args exceed %d", ErrArrayTooLong, MaxArrayLen)
		}
	}
	return args, nil
}

// readLineLimited reads until '\n', enforcing maxLen without unbounded allocations.
// It strips trailing "\r\n" or "\n".
func readLineLimited(r *bufio.Reader, maxLen int) ([]byte, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(out)+len(frag) > maxLen+2 {
			return nil, ErrLineTooLong
		}
		if err == nil {
			if out == nil {
				out = frag
			} else {
				out = append(out, frag...)
			}
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			out = append(out, frag...)
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(out)+len(frag) == 0 {
				return nil, io.EOF
			}
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}

	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	if len(out) > 0 && out[len(out)-1] == '\r' {
		out = out[:len(out)-1]
	}
	if len(out) > maxLen {
		return nil, ErrLineTooLong
	}
	return out, nil
}

func parseStrictInt(b []byte) (int64, error) {
	if len(b) == 0 || len(b) > 20 {
		return 0, ErrProtocol
	}
	start := 0
	if b[0] == '-' {
		if len(b) == 1 {
			return 0, ErrProtocol
		}
		start = 1
	}
	for i := start; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return 0, ErrProtocol
		}
	}
	return strconv.ParseInt(string(b), 10, 64)
}

// respWriter writes RESP2/RESP3 frames and counts bytes written.
type respWriter struct {
	bw    *bufio.Writer
	bytes int64
	err   error
}

func newRESPWriter(w io.Writer) *respWriter {
	return &respWriter{bw: bufio.NewWriterSize(w, 8192)}
}

func (w *respWriter) resetCount()  { w.bytes = 0 }
func (w *respWriter) count() int64 { return w.bytes }

func (w *respWriter) writeRaw(b []byte) {
	if w.err != nil {
		return
	}
	n, err := w.bw.Write(b)
	w.bytes += int64(n)
	if err != nil {
		w.err = err
	}
}

func (w *respWriter) writeString(s string) {
	if w.err != nil {
		return
	}
	n, err := w.bw.WriteString(s)
	w.bytes += int64(n)
	if err != nil {
		w.err = err
	}
}

func (w *respWriter) flush() error {
	if w.err != nil {
		return w.err
	}
	return w.bw.Flush()
}

func (w *respWriter) writeSimple(s string) {
	s = sanitizeLine(s)
	w.writeString("+" + s + "\r\n")
}

func (w *respWriter) writeError(msg string) {
	msg = sanitizeLine(msg)
	w.writeString("-" + msg + "\r\n")
}

func (w *respWriter) writeInt(v int64) {
	w.writeString(":" + strconv.FormatInt(v, 10) + "\r\n")
}

func (w *respWriter) writeBulk(s string) {
	w.writeString("$" + strconv.Itoa(len(s)) + "\r\n")
	w.writeString(s)
	w.writeString("\r\n")
}

func (w *respWriter) writeBulkBytes(b []byte) {
	w.writeString("$" + strconv.Itoa(len(b)) + "\r\n")
	w.writeRaw(b)
	w.writeString("\r\n")
}

func (w *respWriter) writeNull(proto int) {
	if proto >= 3 {
		w.writeString("_\r\n")
	} else {
		w.writeString("$-1\r\n")
	}
}

func (w *respWriter) writeArrayHeader(n int) {
	w.writeString("*" + strconv.Itoa(n) + "\r\n")
}

func (w *respWriter) writeMapHeader(pairs int, proto int) {
	if proto >= 3 {
		w.writeString("%" + strconv.Itoa(pairs) + "\r\n")
	} else {
		w.writeString("*" + strconv.Itoa(pairs*2) + "\r\n")
	}
}

func (w *respWriter) writeStringArray(items []string) {
	w.writeArrayHeader(len(items))
	for _, s := range items {
		w.writeBulk(s)
	}
}

func sanitizeLine(s string) string {
	if !strings.ContainsAny(s, "\r\n") {
		return s
	}
	r := strings.NewReplacer("\r", " ", "\n", " ")
	return r.Replace(s)
}

// matchGlob matches Redis-style glob patterns supporting '*', '?', and '\' escapes.
// Iterative implementation: O(len(pattern)*len(s)) worst-case, zero regex backtracking.
func matchGlob(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	pi, si := 0, 0
	starIdx := -1
	matchIdx := 0

	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
			continue
		}
		if pi < len(pattern) && pattern[pi] == '\\' && pi+1 < len(pattern) {
			if pattern[pi+1] == s[si] {
				pi += 2
				si++
				continue
			}
		} else if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
			continue
		}

		if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
			continue
		}
		return false
	}

	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
