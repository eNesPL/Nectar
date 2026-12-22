package mysql

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	mysqlProtocolVersion = 10
	mysqlServerVersion   = "8.0.36-0ubuntu0.24.04.1"
	authPluginNative     = "mysql_native_password"

	maxPacketSize = 1 << 20 // 1 MB hard limit on incoming packets

	// MySQL client command bytes.
	comQuit       byte = 0x01
	comInitDB     byte = 0x02
	comQuery      byte = 0x03
	comFieldList  byte = 0x04
	comStatistics byte = 0x09
	comPing       byte = 0x0e

	// MySQL capability flags.
	clientLongPassword                uint32 = 0x00000001
	clientFoundRows                   uint32 = 0x00000002
	clientLongFlag                    uint32 = 0x00000004
	clientConnectWithDB               uint32 = 0x00000008
	clientProtocol41                  uint32 = 0x00000200
	clientTransactions                uint32 = 0x00002000
	clientSecureConnection            uint32 = 0x00008000
	clientMultiStatements             uint32 = 0x00010000
	clientMultiResults                uint32 = 0x00020000
	clientPluginAuth                  uint32 = 0x00080000
	clientPluginAuthLenencClientData  uint32 = 0x00200000
	defaultServerCapabilities         uint32 = clientLongPassword |
		clientFoundRows |
		clientLongFlag |
		clientConnectWithDB |
		clientProtocol41 |
		clientTransactions |
		clientSecureConnection |
		clientMultiStatements |
		clientMultiResults |
		clientPluginAuth |
		clientPluginAuthLenencClientData

	serverStatusAutocommit uint16 = 0x0002
	charsetUTF8GeneralCI   byte   = 0x21

	fieldTypeLong      byte = 0x03
	fieldTypeJSON      byte = 0xf5
	fieldTypeVarString byte = 0xfd
)

// ColumnDef describes a single column in a MySQL text-protocol result set.
type ColumnDef struct {
	Name   string
	Type   byte
	Length uint32
}

// generateScramble returns a 20-byte random challenge free of NUL bytes
// so NUL-terminated wire parsers never truncate it.
func generateScramble() [20]byte {
	var out [20]byte
	_, _ = rand.Read(out[:])
	for i := range out {
		// Map to printable ASCII [0x21..0x7e] like real MySQL scramble generators.
		out[i] = 0x21 + (out[i] % 94)
	}
	return out
}

// buildInitialHandshake constructs a MySQL HandshakeV10 payload (without the 4-byte packet header).
func buildInitialHandshake(connID uint32, scramble [20]byte) []byte {
	var buf bytes.Buffer
	buf.Grow(128)

	// Protocol version (1 byte).
	buf.WriteByte(mysqlProtocolVersion)
	// Server version (NUL-terminated string).
	buf.WriteString(mysqlServerVersion)
	buf.WriteByte(0x00)
	// Connection ID (4 bytes LE).
	var tmp4 [4]byte
	binary.LittleEndian.PutUint32(tmp4[:], connID)
	buf.Write(tmp4[:])
	// auth-plugin-data-part-1 (8 bytes).
	buf.Write(scramble[:8])
	// filler (1 byte).
	buf.WriteByte(0x00)
	// capability_flags_1 (lower 2 bytes LE).
	var tmp2 [2]byte
	binary.LittleEndian.PutUint16(tmp2[:], uint16(defaultServerCapabilities&0xffff))
	buf.Write(tmp2[:])
	// character_set (1 byte).
	buf.WriteByte(charsetUTF8GeneralCI)
	// status_flags (2 bytes LE).
	binary.LittleEndian.PutUint16(tmp2[:], serverStatusAutocommit)
	buf.Write(tmp2[:])
	// capability_flags_2 (upper 2 bytes LE).
	binary.LittleEndian.PutUint16(tmp2[:], uint16((defaultServerCapabilities>>16)&0xffff))
	buf.Write(tmp2[:])
	// length of auth-plugin-data (20 bytes scramble + 1 NUL = 21).
	buf.WriteByte(21)
	// reserved (10 zero bytes).
	var reserved [10]byte
	buf.Write(reserved[:])
	// auth-plugin-data-part-2 (12 bytes) + NUL terminator (13 bytes total).
	buf.Write(scramble[8:20])
	buf.WriteByte(0x00)
	// auth_plugin_name (NUL-terminated).
	buf.WriteString(authPluginNative)
	buf.WriteByte(0x00)

	return buf.Bytes()
}

// ParseHandshakeResponse parses a MySQL HandshakeResponse41 packet payload.
// It is exported for fuzzing and hardened against malformed or truncated input.
func ParseHandshakeResponse(payload []byte) (username string, database string, authResp []byte, err error) {
	if len(payload) < 32 {
		return "", "", nil, errors.New("mysql: handshake response too short")
	}
	if len(payload) > maxPacketSize {
		return "", "", nil, errors.New("mysql: handshake response exceeds maximum size")
	}

	clientFlags := binary.LittleEndian.Uint32(payload[0:4])
	offset := 32

	// Username: NUL-terminated string.
	nulIdx := bytes.IndexByte(payload[offset:], 0x00)
	if nulIdx < 0 {
		return "", "", nil, errors.New("mysql: unterminated username in handshake response")
	}
	username = string(payload[offset : offset+nulIdx])
	offset += nulIdx + 1

	// Auth response depends on client capability flags.
	if clientFlags&clientPluginAuthLenencClientData != 0 {
		authLen, n, ok := readLenEncInt(payload[offset:])
		if !ok {
			return "", "", nil, errors.New("mysql: invalid lenenc auth response length")
		}
		offset += n
		if authLen > uint64(len(payload)-offset) {
			return "", "", nil, errors.New("mysql: truncated lenenc auth response")
		}
		if authLen > 0 {
			authResp = make([]byte, int(authLen))
			copy(authResp, payload[offset:offset+int(authLen)])
			offset += int(authLen)
		}
	} else if clientFlags&clientSecureConnection != 0 {
		if offset >= len(payload) {
			return "", "", nil, errors.New("mysql: missing auth response length byte")
		}
		authLen := int(payload[offset])
		offset++
		if authLen > len(payload)-offset {
			return "", "", nil, errors.New("mysql: truncated auth response")
		}
		if authLen > 0 {
			authResp = make([]byte, authLen)
			copy(authResp, payload[offset:offset+authLen])
			offset += authLen
		}
	} else {
		nulIdx = bytes.IndexByte(payload[offset:], 0x00)
		if nulIdx < 0 {
			return "", "", nil, errors.New("mysql: unterminated auth response")
		}
		if nulIdx > 0 {
			authResp = make([]byte, nulIdx)
			copy(authResp, payload[offset:offset+nulIdx])
		}
		offset += nulIdx + 1
	}

	// Optional database name when CLIENT_CONNECT_WITH_DB is set.
	if clientFlags&clientConnectWithDB != 0 && offset < len(payload) {
		nulIdx = bytes.IndexByte(payload[offset:], 0x00)
		if nulIdx < 0 {
			database = string(payload[offset:])
		} else {
			database = string(payload[offset : offset+nulIdx])
		}
	}

	return username, database, authResp, nil
}

// nativePasswordResponse computes MySQL mysql_native_password response:
// SHA1(password) XOR SHA1(scramble || SHA1(SHA1(password))).
func nativePasswordResponse(scramble []byte, password string) []byte {
	if password == "" {
		return nil
	}
	stage1 := sha1.Sum([]byte(password))
	stage2 := sha1.Sum(stage1[:])

	h := sha1.New()
	h.Write(scramble)
	h.Write(stage2[:])
	stage3 := h.Sum(nil)

	out := make([]byte, sha1.Size)
	for i := 0; i < sha1.Size; i++ {
		out[i] = stage1[i] ^ stage3[i]
	}
	return out
}

// verifyNativePassword checks authResp against the expected mysql_native_password hash in constant time.
func verifyNativePassword(authResp, scramble []byte, password string) bool {
	if len(authResp) != sha1.Size || len(scramble) == 0 || password == "" {
		return false
	}
	expected := nativePasswordResponse(scramble, password)
	return subtle.ConstantTimeCompare(authResp, expected) == 1
}

// readPacket reads a single MySQL wire packet, enforcing maxPacketSize.
func readPacket(r io.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	length := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	seq := hdr[3]
	if length > maxPacketSize {
		return seq, nil, fmt.Errorf("mysql: packet length %d exceeds max %d", length, maxPacketSize)
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return seq, nil, err
		}
	}
	return seq, payload, nil
}

type packetWriter struct {
	bw    *bufio.Writer
	bytes int64
	err   error
}

func newPacketWriter(w io.Writer) *packetWriter {
	return &packetWriter{bw: bufio.NewWriterSize(w, 8192)}
}

func (w *packetWriter) resetCount() { w.bytes = 0 }
func (w *packetWriter) count() int64 { return w.bytes }

func (w *packetWriter) flush() error {
	if w.err != nil {
		return w.err
	}
	w.err = w.bw.Flush()
	return w.err
}

func (w *packetWriter) writePacket(seq byte, payload []byte) {
	if w.err != nil {
		return
	}
	n := len(payload)
	var hdr [4]byte
	hdr[0] = byte(n)
	hdr[1] = byte(n >> 8)
	hdr[2] = byte(n >> 16)
	hdr[3] = seq

	nw, err := w.bw.Write(hdr[:])
	w.bytes += int64(nw)
	if err != nil {
		w.err = err
		return
	}
	if n > 0 {
		nw, err = w.bw.Write(payload)
		w.bytes += int64(nw)
		if err != nil {
			w.err = err
		}
	}
}

func (w *packetWriter) writeOK(seq byte, affectedRows, lastInsertID uint64) {
	var buf bytes.Buffer
	buf.WriteByte(0x00) // OK header
	appendLenEncInt(&buf, affectedRows)
	appendLenEncInt(&buf, lastInsertID)
	var tmp [2]byte
	binary.LittleEndian.PutUint16(tmp[:], serverStatusAutocommit)
	buf.Write(tmp[:])
	// warnings = 0
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)
	w.writePacket(seq, buf.Bytes())
}

func (w *packetWriter) writeERR(seq byte, code uint16, sqlState, msg string) {
	var buf bytes.Buffer
	buf.WriteByte(0xff) // ERR header
	var tmp [2]byte
	binary.LittleEndian.PutUint16(tmp[:], code)
	buf.Write(tmp[:])
	buf.WriteByte('#')
	if len(sqlState) != 5 {
		sqlState = "HY000"
	}
	buf.WriteString(sqlState)
	buf.WriteString(msg)
	w.writePacket(seq, buf.Bytes())
}

func (w *packetWriter) writeEOF(seq byte) {
	w.writePacket(seq, []byte{
		0xfe,       // EOF header
		0x00, 0x00, // warnings
		byte(serverStatusAutocommit), byte(serverStatusAutocommit >> 8),
	})
}

// writeResultSet writes a complete MySQL text-protocol result set starting at sequence ID 1.
func (w *packetWriter) writeResultSet(schema, table string, cols []ColumnDef, rows [][]string) {
	seq := byte(1)

	// 1. Column count packet.
	var countBuf bytes.Buffer
	appendLenEncInt(&countBuf, uint64(len(cols)))
	w.writePacket(seq, countBuf.Bytes())
	seq++

	// 2. Column definition packets.
	for _, col := range cols {
		colLen := col.Length
		if colLen == 0 {
			colLen = 255
		}
		colType := col.Type
		if colType == 0 {
			colType = fieldTypeVarString
		}
		var buf bytes.Buffer
		appendLenEncString(&buf, "def")
		appendLenEncString(&buf, schema)
		appendLenEncString(&buf, table)
		appendLenEncString(&buf, table)
		appendLenEncString(&buf, col.Name)
		appendLenEncString(&buf, col.Name)
		buf.WriteByte(0x0c) // length of fixed-length fields
		var tmp2 [2]byte
		binary.LittleEndian.PutUint16(tmp2[:], uint16(charsetUTF8GeneralCI))
		buf.Write(tmp2[:])
		var tmp4 [4]byte
		binary.LittleEndian.PutUint32(tmp4[:], colLen)
		buf.Write(tmp4[:])
		buf.WriteByte(colType)
		buf.Write([]byte{0x00, 0x00}) // flags
		buf.WriteByte(0x00)           // decimals
		buf.Write([]byte{0x00, 0x00}) // filler
		w.writePacket(seq, buf.Bytes())
		seq++
	}

	// 3. Intermediate EOF packet.
	w.writeEOF(seq)
	seq++

	// 4. Text resultset rows.
	for _, row := range rows {
		var buf bytes.Buffer
		for i := range cols {
			if i < len(row) {
				appendLenEncString(&buf, row[i])
			} else {
				buf.WriteByte(0xfb) // NULL
			}
		}
		w.writePacket(seq, buf.Bytes())
		seq++
	}

	// 5. Final EOF packet.
	w.writeEOF(seq)
}

func appendLenEncInt(buf *bytes.Buffer, n uint64) {
	switch {
	case n < 251:
		buf.WriteByte(byte(n))
	case n < 1<<16:
		buf.WriteByte(0xfc)
		buf.WriteByte(byte(n))
		buf.WriteByte(byte(n >> 8))
	case n < 1<<24:
		buf.WriteByte(0xfd)
		buf.WriteByte(byte(n))
		buf.WriteByte(byte(n >> 8))
		buf.WriteByte(byte(n >> 16))
	default:
		buf.WriteByte(0xfe)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], n)
		buf.Write(b[:])
	}
}

func appendLenEncString(buf *bytes.Buffer, s string) {
	appendLenEncInt(buf, uint64(len(s)))
	buf.WriteString(s)
}

func readLenEncInt(b []byte) (val uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	first := b[0]
	switch {
	case first < 0xfb:
		return uint64(first), 1, true
	case first == 0xfc:
		if len(b) < 3 {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3, true
	case first == 0xfd:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case first == 0xfe:
		if len(b) < 9 {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9, true
	default:
		return 0, 0, false
	}
}
