package postgres

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// ProtocolV3 is the PostgreSQL Wire Protocol 3.0 version code (3 << 16).
	ProtocolV3 int32 = 196608
	// SSLRequestCode is the PostgreSQL SSLRequest startup code (80877103).
	SSLRequestCode int32 = 80877103
	// CancelRequestCode is the PostgreSQL CancelRequest startup code (80877102).
	CancelRequestCode int32 = 80877102
	// GSSENCRequestCode is the PostgreSQL GSSENCRequest startup code (80877104).
	GSSENCRequestCode int32 = 80877104

	// MaxStartupBytes bounds the maximum allowed StartupMessage length (64 KB).
	MaxStartupBytes = 64 * 1024
	// MaxMessageBytes bounds the maximum allowed regular frontend message length (1 MB).
	MaxMessageBytes = 1 << 20
	// MaxStartupParams bounds the maximum number of key/value pairs in StartupMessage.
	MaxStartupParams = 128

	// PostgreSQL built-in type OIDs.
	oidBool        int32 = 16
	oidInt8        int32 = 20
	oidInt4        int32 = 23
	oidText        int32 = 25
	oidOid         int32 = 26
	oidFloat4      int32 = 700
	oidTimestamptz int32 = 1184
	oidNumeric     int32 = 1700
	oidUUID        int32 = 2950
	oidJSONB       int32 = 3802
)

var (
	// ErrPacketTooSmall indicates a PostgreSQL wire packet shorter than the minimum header size.
	ErrPacketTooSmall = errors.New("postgres: packet too small")
	// ErrPacketTooLarge indicates a PostgreSQL wire packet exceeding the configured size limit.
	ErrPacketTooLarge = errors.New("postgres: packet too large")
	// ErrUnsupportedProtocol indicates an unsupported startup protocol version or request code.
	ErrUnsupportedProtocol = errors.New("postgres: unsupported protocol version")
	// ErrMalformedStartup indicates malformed startup key/value parameters.
	ErrMalformedStartup = errors.New("postgres: malformed startup message")
)

type columnDef struct {
	Name     string
	TypeOID  int32
	TypeSize int16
}

func textCol(name string) columnDef {
	return columnDef{Name: name, TypeOID: oidText, TypeSize: -1}
}

func uuidCol(name string) columnDef {
	return columnDef{Name: name, TypeOID: oidUUID, TypeSize: 16}
}

func jsonbCol(name string) columnDef {
	return columnDef{Name: name, TypeOID: oidJSONB, TypeSize: -1}
}

func int4Col(name string) columnDef {
	return columnDef{Name: name, TypeOID: oidInt4, TypeSize: 4}
}

func boolCol(name string) columnDef {
	return columnDef{Name: name, TypeOID: oidBool, TypeSize: 1}
}

func tsCol(name string) columnDef {
	return columnDef{Name: name, TypeOID: oidTimestamptz, TypeSize: 8}
}

func numericCol(name string) columnDef {
	return columnDef{Name: name, TypeOID: oidNumeric, TypeSize: -1}
}

// ParseStartup reads a PostgreSQL Wire Protocol v3 StartupMessage or SSLRequest from r.
// If the packet is an SSLRequest (code 80877103), it returns (nil, true, nil).
// Otherwise it validates ProtocolV3 (196608) and parses null-terminated key/value startup parameters.
// Packet length is strictly bounded by MaxStartupBytes (64 KB).
func ParseStartup(r io.Reader) (map[string]string, bool, error) {
	if r == nil {
		return nil, false, ErrMalformedStartup
	}

	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, false, err
	}

	pktLen := int(int32(binary.BigEndian.Uint32(hdr[0:4])))
	code := int32(binary.BigEndian.Uint32(hdr[4:8]))

	if pktLen < 8 {
		return nil, false, ErrPacketTooSmall
	}
	if pktLen > MaxStartupBytes {
		return nil, false, ErrPacketTooLarge
	}

	if code == SSLRequestCode {
		if pktLen != 8 {
			return nil, false, ErrMalformedStartup
		}
		return nil, true, nil
	}

	if code != ProtocolV3 {
		return nil, false, fmt.Errorf("%w: %d", ErrUnsupportedProtocol, code)
	}

	bodyLen := pktLen - 8
	body := make([]byte, bodyLen)
	if bodyLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, false, err
		}
	}

	params := make(map[string]string)
	pos := 0
	for pos < len(body) {
		if body[pos] == 0 {
			// Final terminating NUL byte.
			break
		}
		if len(params) >= MaxStartupParams {
			return nil, false, ErrMalformedStartup
		}
		kEnd := bytes.IndexByte(body[pos:], 0)
		if kEnd <= 0 {
			return nil, false, ErrMalformedStartup
		}
		key := string(body[pos : pos+kEnd])
		pos += kEnd + 1
		if pos >= len(body) {
			return nil, false, ErrMalformedStartup
		}
		vEnd := bytes.IndexByte(body[pos:], 0)
		if vEnd < 0 {
			return nil, false, ErrMalformedStartup
		}
		val := string(body[pos : pos+vEnd])
		pos += vEnd + 1
		params[key] = val
	}

	return params, false, nil
}

// readMessage reads a single regular PostgreSQL v3 frontend message (type byte + int32 length + payload).
func readMessage(r io.Reader, maxBytes int) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	msgType := hdr[0]
	msgLen := int(int32(binary.BigEndian.Uint32(hdr[1:5])))
	if msgLen < 4 {
		return 0, nil, ErrPacketTooSmall
	}
	if msgLen > maxBytes {
		return 0, nil, ErrPacketTooLarge
	}
	payloadLen := msgLen - 4
	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return msgType, payload, nil
}

func readCString(b []byte) (string, []byte) {
	idx := bytes.IndexByte(b, 0)
	if idx < 0 {
		return string(b), nil
	}
	return string(b[:idx]), b[idx+1:]
}

type pgWriter struct {
	bw      *bufio.Writer
	written int64
	err     error
}

func newPGWriter(w io.Writer) *pgWriter {
	return &pgWriter{
		bw: bufio.NewWriterSize(w, 16384),
	}
}

func (w *pgWriter) resetCount() {
	w.written = 0
}

func (w *pgWriter) count() int64 {
	return w.written
}

func (w *pgWriter) writeRaw(b []byte) {
	if w.err != nil {
		return
	}
	n, err := w.bw.Write(b)
	w.written += int64(n)
	if err != nil {
		w.err = err
	}
}

func (w *pgWriter) writeByte(b byte) {
	if w.err != nil {
		return
	}
	if err := w.bw.WriteByte(b); err != nil {
		w.err = err
		return
	}
	w.written++
}

func (w *pgWriter) flush() error {
	if w.err != nil {
		return w.err
	}
	if err := w.bw.Flush(); err != nil {
		w.err = err
		return err
	}
	return nil
}

func (w *pgWriter) writeMessage(msgType byte, payload []byte) {
	var hdr [5]byte
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(4+len(payload)))
	w.writeRaw(hdr[:])
	if len(payload) > 0 {
		w.writeRaw(payload)
	}
}

func (w *pgWriter) writeSSLReject() {
	w.writeByte('N')
}

func (w *pgWriter) writeAuthCleartext() {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], 3)
	w.writeMessage('R', payload[:])
}

func (w *pgWriter) writeAuthOK() {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], 0)
	w.writeMessage('R', payload[:])
}

func (w *pgWriter) writeParamStatus(key, val string) {
	buf := make([]byte, 0, len(key)+len(val)+2)
	buf = append(buf, key...)
	buf = append(buf, 0)
	buf = append(buf, val...)
	buf = append(buf, 0)
	w.writeMessage('S', buf)
}

func (w *pgWriter) writeBackendKeyData(pid, secret int32) {
	var payload [8]byte
	binary.BigEndian.PutUint32(payload[0:4], uint32(pid))
	binary.BigEndian.PutUint32(payload[4:8], uint32(secret))
	w.writeMessage('K', payload[:])
}

func (w *pgWriter) writeReadyForQuery(status byte) {
	w.writeMessage('Z', []byte{status})
}

func (w *pgWriter) writeRowDescription(cols []columnDef) {
	var buf bytes.Buffer
	var tmp [4]byte
	binary.BigEndian.PutUint16(tmp[:2], uint16(len(cols)))
	buf.Write(tmp[:2])
	for _, col := range cols {
		buf.WriteString(col.Name)
		buf.WriteByte(0)
		// tableOID = 0
		buf.Write([]byte{0, 0, 0, 0})
		// attrNum = 0
		buf.Write([]byte{0, 0})
		// typeOID
		binary.BigEndian.PutUint32(tmp[:4], uint32(col.TypeOID))
		buf.Write(tmp[:4])
		// typeSize
		binary.BigEndian.PutUint16(tmp[:2], uint16(col.TypeSize))
		buf.Write(tmp[:2])
		// typeMod = -1
		binary.BigEndian.PutUint32(tmp[:4], 0xffffffff)
		buf.Write(tmp[:4])
		// formatCode = 0 (text)
		buf.Write([]byte{0, 0})
	}
	w.writeMessage('T', buf.Bytes())
}

func (w *pgWriter) writeDataRow(vals []string) {
	var buf bytes.Buffer
	var tmp [4]byte
	binary.BigEndian.PutUint16(tmp[:2], uint16(len(vals)))
	buf.Write(tmp[:2])
	for _, v := range vals {
		binary.BigEndian.PutUint32(tmp[:4], uint32(len(v)))
		buf.Write(tmp[:4])
		buf.WriteString(v)
	}
	w.writeMessage('D', buf.Bytes())
}

func (w *pgWriter) writeCommandComplete(tag string) {
	buf := make([]byte, len(tag)+1)
	copy(buf, tag)
	buf[len(tag)] = 0
	w.writeMessage('C', buf)
}

func (w *pgWriter) writeEmptyQueryResponse() {
	w.writeMessage('I', nil)
}

func (w *pgWriter) writeParseComplete() {
	w.writeMessage('1', nil)
}

func (w *pgWriter) writeBindComplete() {
	w.writeMessage('2', nil)
}

func (w *pgWriter) writeCloseComplete() {
	w.writeMessage('3', nil)
}

func (w *pgWriter) writeNoData() {
	w.writeMessage('n', nil)
}

func (w *pgWriter) writeParameterDescription() {
	w.writeMessage('t', []byte{0, 0})
}

func (w *pgWriter) writeErrorResponse(code, msg, hint string) {
	var buf bytes.Buffer
	writeField := func(k byte, v string) {
		buf.WriteByte(k)
		buf.WriteString(v)
		buf.WriteByte(0)
	}
	writeField('S', "ERROR")
	writeField('V', "ERROR")
	if code == "" {
		code = "42601"
	}
	writeField('C', code)
	writeField('M', msg)
	if hint != "" {
		writeField('H', hint)
	}
	buf.WriteByte(0)
	w.writeMessage('E', buf.Bytes())
}
