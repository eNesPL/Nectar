package mssql

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf16"
)

const (
	// TDS packet types (MS-TDS 2.2.3.1.1).
	packetSQLBatch    byte = 0x01
	packetTabularResp byte = 0x04
	packetAttention   byte = 0x06
	packetTDS7Login   byte = 0x10
	packetPreLogin    byte = 0x12

	// TDS packet status flags.
	statusNormal byte = 0x00
	statusEOM    byte = 0x01

	// TDS Pre-Login option tokens.
	preLoginVersion    byte = 0x00
	preLoginEncryption byte = 0x01
	preLoginInstOpt    byte = 0x02
	preLoginThreadID   byte = 0x03
	preLoginMARS       byte = 0x04
	preLoginTerminator byte = 0xFF

	// Encryption option values.
	encryptNotSup byte = 0x02

	// TDS token types.
	tokenColMetaData byte = 0x81
	tokenLoginAck    byte = 0xAD
	tokenInfo        byte = 0xAB
	tokenRow         byte = 0xD1
	tokenEnvChange   byte = 0xE3
	tokenDone        byte = 0xFD

	// TDS column data types.
	typeNVarChar byte = 0xE7

	// TDS limits.
	tdsHeaderSize   = 8
	maxTDSPacketLen = 32768
	maxTDSMessage   = 1 << 20 // 1 MiB
	defaultPktSize  = 4096

	// SQL Server 2022 CU15 version: 16.0.4135.
	sqlMajorVersion byte   = 16
	sqlMinorVersion byte   = 0
	sqlBuildNumber  uint16 = 4135
)

var (
	errShortPacket         = errors.New("tds: packet length smaller than header")
	errMessageTooLarge     = errors.New("tds: reassembled message exceeds limit")
	errShortLogin7         = errors.New("tds: login7 payload too short")
	errInvalidLogin7Offset = errors.New("tds: login7 field offset out of bounds")
)

type tdsMessage struct {
	pktType byte
	spid    uint16
	payload []byte
}

// readTDSMessage reads one or more TDS packets until EOM (status & 0x01 != 0)
// and returns the reassembled message payload.
func readTDSMessage(r io.Reader) (tdsMessage, error) {
	var (
		hdr      [tdsHeaderSize]byte
		pktType  byte
		spid     uint16
		buf      bytes.Buffer
		firstPkt = true
	)

	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return tdsMessage{}, err
		}
		pType := hdr[0]
		status := hdr[1]
		pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
		pktSPID := binary.BigEndian.Uint16(hdr[4:6])

		if pktLen < tdsHeaderSize {
			return tdsMessage{}, errShortPacket
		}
		if firstPkt {
			pktType = pType
			spid = pktSPID
			firstPkt = false
		}

		bodyLen := pktLen - tdsHeaderSize
		if buf.Len()+bodyLen > maxTDSMessage {
			return tdsMessage{}, errMessageTooLarge
		}
		if bodyLen > 0 {
			chunk := make([]byte, bodyLen)
			if _, err := io.ReadFull(r, chunk); err != nil {
				return tdsMessage{}, err
			}
			buf.Write(chunk)
		}

		if status&statusEOM != 0 {
			return tdsMessage{
				pktType: pktType,
				spid:    spid,
				payload: buf.Bytes(),
			}, nil
		}
	}
}

// writeTDSMessage fragments payload into TDS Tabular Result (0x04) packets
// and writes them to w, returning total bytes written.
func writeTDSMessage(w io.Writer, pktType byte, spid uint16, payload []byte) (int64, error) {
	maxPayload := defaultPktSize - tdsHeaderSize
	var total int64
	pktID := byte(1)

	if len(payload) == 0 {
		var hdr [tdsHeaderSize]byte
		hdr[0] = pktType
		hdr[1] = statusEOM
		binary.BigEndian.PutUint16(hdr[2:4], tdsHeaderSize)
		binary.BigEndian.PutUint16(hdr[4:6], spid)
		hdr[6] = pktID
		hdr[7] = 0
		n, err := w.Write(hdr[:])
		return int64(n), err
	}

	for offset := 0; offset < len(payload); {
		end := offset + maxPayload
		status := statusNormal
		if end >= len(payload) {
			end = len(payload)
			status = statusEOM
		}
		chunk := payload[offset:end]
		pktLen := uint16(tdsHeaderSize + len(chunk))

		pkt := make([]byte, pktLen)
		pkt[0] = pktType
		pkt[1] = status
		binary.BigEndian.PutUint16(pkt[2:4], pktLen)
		binary.BigEndian.PutUint16(pkt[4:6], spid)
		pkt[6] = pktID
		pkt[7] = 0
		copy(pkt[tdsHeaderSize:], chunk)

		n, err := w.Write(pkt)
		total += int64(n)
		if err != nil {
			return total, err
		}
		offset = end
		pktID++
	}
	return total, nil
}

// ParseLogin7 parses a TDS 7.x LOGIN7 packet payload and extracts UTF-16LE
// username, deobfuscated password (XOR 0xA5 + nibble swap), application name,
// and database name. Safe against malformed or truncated inputs.
func ParseLogin7(payload []byte) (username, password, appName, dbName string, err error) {
	// Minimum fixed header (36 bytes) + offset/length entries through Database (byte 72).
	if len(payload) < 72 {
		return "", "", "", "", errShortLogin7
	}

	readField := func(pos int) ([]byte, error) {
		off := int(binary.LittleEndian.Uint16(payload[pos : pos+2]))
		cch := int(binary.LittleEndian.Uint16(payload[pos+2 : pos+4]))
		if cch == 0 {
			return nil, nil
		}
		byteLen := cch * 2
		if off < 0 || off > len(payload) || byteLen > len(payload)-off {
			return nil, fmt.Errorf("%w: offset=%d chars=%d total=%d", errInvalidLogin7Offset, off, cch, len(payload))
		}
		return payload[off : off+byteLen], nil
	}

	// Offsets per MS-TDS 2.2.6.4:
	// 36: HostName, 40: UserName, 44: Password, 48: AppName, 52: ServerName,
	// 56: Unused/Extension, 60: CltIntName, 64: Language, 68: Database.
	userRaw, err := readField(40)
	if err != nil {
		return "", "", "", "", err
	}
	passRaw, err := readField(44)
	if err != nil {
		return "", "", "", "", err
	}
	appRaw, err := readField(48)
	if err != nil {
		return "", "", "", "", err
	}
	dbRaw, err := readField(68)
	if err != nil {
		return "", "", "", "", err
	}

	username = decodeUTF16LE(userRaw)
	password = decodeTDSPassword(passRaw)
	appName = decodeUTF16LE(appRaw)
	dbName = decodeUTF16LE(dbRaw)
	return username, password, appName, dbName, nil
}

// decodeTDSPassword reverses MS-TDS password obfuscation (XOR 0xA5 then swap nibbles)
// and decodes the resulting UTF-16LE bytes.
func decodeTDSPassword(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	dec := make([]byte, len(raw))
	for i, b := range raw {
		x := b ^ 0xA5
		dec[i] = ((x << 4) & 0xF0) | ((x >> 4) & 0x0F)
	}
	return decodeUTF16LE(dec)
}

// decodeUTF16LE decodes little-endian UTF-16 bytes into a Go string.
func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}

// encodeUTF16LE encodes a Go string into little-endian UTF-16 bytes.
func encodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

// decodeSQLBatch strips an optional TDS 7.2+ ALL_HEADERS prefix and decodes
// the remaining UTF-16LE SQL batch text.
func decodeSQLBatch(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	data := payload
	if len(payload) >= 10 {
		totalLen := int(binary.LittleEndian.Uint32(payload[0:4]))
		hdrLen := int(binary.LittleEndian.Uint32(payload[4:8]))
		hdrType := binary.LittleEndian.Uint16(payload[8:10])
		if totalLen >= 10 && totalLen <= len(payload) && hdrLen >= 6 && 4+hdrLen <= totalLen && (hdrType >= 1 && hdrType <= 3) {
			data = payload[totalLen:]
		}
	}
	return decodeUTF16LE(data)
}

// buildPreLoginResponse constructs a TDS Pre-Login response advertising
// SQL Server 16.0.4135 and ENCRYPT_NOT_SUP (0x02).
func buildPreLoginResponse() []byte {
	type opt struct {
		token byte
		data  []byte
	}
	ver := []byte{
		sqlMajorVersion,
		sqlMinorVersion,
		byte(sqlBuildNumber >> 8),
		byte(sqlBuildNumber & 0xFF),
		0x00, 0x00, // sub-build
	}
	opts := []opt{
		{token: preLoginVersion, data: ver},
		{token: preLoginEncryption, data: []byte{encryptNotSup}},
		{token: preLoginInstOpt, data: []byte{0x00}},
		{token: preLoginThreadID, data: []byte{0x00, 0x00, 0x00, 0x00}},
		{token: preLoginMARS, data: []byte{0x00}},
	}

	headerLen := len(opts)*5 + 1
	var buf bytes.Buffer
	offset := headerLen
	for _, o := range opts {
		buf.WriteByte(o.token)
		var tmp [4]byte
		binary.BigEndian.PutUint16(tmp[0:2], uint16(offset))
		binary.BigEndian.PutUint16(tmp[2:4], uint16(len(o.data)))
		buf.Write(tmp[:])
		offset += len(o.data)
	}
	buf.WriteByte(preLoginTerminator)
	for _, o := range opts {
		buf.Write(o.data)
	}
	return buf.Bytes()
}

// buildLoginAckResponse constructs ENVCHANGE + LOGINACK + DONE tokens for a successful login.
func buildLoginAckResponse(dbName, serverName string) []byte {
	if dbName == "" {
		dbName = "master"
	}
	var buf bytes.Buffer
	writeEnvChangeToken(&buf, 0x01, dbName, "master")  // Database
	writeEnvChangeToken(&buf, 0x04, "4096", "4096")    // Packet size
	writeInfoToken(&buf, 5701, "Changed database context to '"+dbName+"'.", serverName)
	writeLoginAckToken(&buf, "Microsoft SQL Server")
	writeDoneToken(&buf, 0x0000, 0x0000, 0)
	return buf.Bytes()
}

func writeBVarchar(buf *bytes.Buffer, s string) {
	u16 := utf16.Encode([]rune(s))
	if len(u16) > 255 {
		u16 = u16[:255]
	}
	buf.WriteByte(byte(len(u16)))
	var tmp [2]byte
	for _, v := range u16 {
		binary.LittleEndian.PutUint16(tmp[:], v)
		buf.Write(tmp[:])
	}
}

func writeUSVarchar(buf *bytes.Buffer, s string) {
	u16 := utf16.Encode([]rune(s))
	if len(u16) > 65535 {
		u16 = u16[:65535]
	}
	var tmp [2]byte
	binary.LittleEndian.PutUint16(tmp[:], uint16(len(u16)))
	buf.Write(tmp[:])
	for _, v := range u16 {
		binary.LittleEndian.PutUint16(tmp[:], v)
		buf.Write(tmp[:])
	}
}

func writeEnvChangeToken(buf *bytes.Buffer, envType byte, newVal, oldVal string) {
	var body bytes.Buffer
	body.WriteByte(envType)
	writeBVarchar(&body, newVal)
	writeBVarchar(&body, oldVal)

	buf.WriteByte(tokenEnvChange)
	var lenBuf [2]byte
	binary.LittleEndian.PutUint16(lenBuf[:], uint16(body.Len()))
	buf.Write(lenBuf[:])
	buf.Write(body.Bytes())
}

func writeLoginAckToken(buf *bytes.Buffer, progName string) {
	var body bytes.Buffer
	body.WriteByte(0x01)                        // Interface: SQL_TSQL
	body.Write([]byte{0x74, 0x00, 0x00, 0x04})  // TDS 7.4
	writeBVarchar(&body, progName)
	body.Write([]byte{
		sqlMajorVersion,
		sqlMinorVersion,
		byte(sqlBuildNumber >> 8),
		byte(sqlBuildNumber & 0xFF),
	})

	buf.WriteByte(tokenLoginAck)
	var lenBuf [2]byte
	binary.LittleEndian.PutUint16(lenBuf[:], uint16(body.Len()))
	buf.Write(lenBuf[:])
	buf.Write(body.Bytes())
}

func writeInfoToken(buf *bytes.Buffer, number int32, msg, serverName string) {
	var body bytes.Buffer
	var numBuf [4]byte
	binary.LittleEndian.PutUint32(numBuf[:], uint32(number))
	body.Write(numBuf[:])
	body.WriteByte(1) // State
	body.WriteByte(0) // Class (0 = informational)
	writeUSVarchar(&body, msg)
	writeBVarchar(&body, serverName)
	writeBVarchar(&body, "") // ProcName
	var lineBuf [4]byte
	binary.LittleEndian.PutUint32(lineBuf[:], 1) // LineNumber (4 bytes in TDS 7.2+)
	body.Write(lineBuf[:])

	buf.WriteByte(tokenInfo)
	var lenBuf [2]byte
	binary.LittleEndian.PutUint16(lenBuf[:], uint16(body.Len()))
	buf.Write(lenBuf[:])
	buf.Write(body.Bytes())
}

func writeDoneToken(buf *bytes.Buffer, status, curCmd uint16, rowCount uint64) {
	var tmp [13]byte
	tmp[0] = tokenDone
	binary.LittleEndian.PutUint16(tmp[1:3], status)
	binary.LittleEndian.PutUint16(tmp[3:5], curCmd)
	binary.LittleEndian.PutUint64(tmp[5:13], rowCount)
	buf.Write(tmp[:])
}

// buildResultSet builds COLMETADATA + ROW(s) + DONE tokens for NVARCHAR string columns.
func buildResultSet(columns []string, rows [][]string) []byte {
	var buf bytes.Buffer

	// COLMETADATA (0x81)
	buf.WriteByte(tokenColMetaData)
	var tmp2 [2]byte
	binary.LittleEndian.PutUint16(tmp2[:], uint16(len(columns)))
	buf.Write(tmp2[:])

	collation := []byte{0x09, 0x04, 0xD0, 0x00, 0x34} // SQL_Latin1_General_CP1_CI_AS
	for _, col := range columns {
		buf.Write([]byte{0x00, 0x00, 0x00, 0x00}) // UserType
		buf.Write([]byte{0x01, 0x00})             // Flags: nullable
		buf.WriteByte(typeNVarChar)               // NVARCHAR
		binary.LittleEndian.PutUint16(tmp2[:], 8000)
		buf.Write(tmp2[:])
		buf.Write(collation)
		writeBVarchar(&buf, col)
	}

	// ROW (0xD1)
	for _, r := range rows {
		buf.WriteByte(tokenRow)
		for i := range columns {
			val := ""
			if i < len(r) {
				val = r[i]
			}
			enc := encodeUTF16LE(val)
			if len(enc) > 8000 {
				enc = enc[:8000]
			}
			binary.LittleEndian.PutUint16(tmp2[:], uint16(len(enc)))
			buf.Write(tmp2[:])
			buf.Write(enc)
		}
	}

	// DONE (0xFD) with DONE_COUNT (0x0010)
	writeDoneToken(&buf, 0x0010, 0x00C1, uint64(len(rows)))
	return buf.Bytes()
}
