package ics

import (
	"errors"
	"strconv"
	"strings"
)

const (
	MaxSNMPPacketBytes = 4096
	maxSNMPVarBinds    = 64
	maxSNMPOIDArcs     = 64
	maxCommunityLen    = 256

	// ASN.1 / BER tags.
	tagInteger      byte = 0x02
	tagOctetString  byte = 0x04
	tagNull         byte = 0x05
	tagObjectID     byte = 0x06
	tagSequence     byte = 0x30
	tagTimeTicks    byte = 0x43
	tagNoSuchObject byte = 0x80
	tagEndOfMibView byte = 0x82

	// SNMP PDU context-specific tags.
	PDUGetRequest     byte = 0xA0
	PDUGetNextRequest byte = 0xA1
	PDUGetResponse    byte = 0xA2
	PDUSetRequest     byte = 0xA3

	// SNMP version numbers.
	SNMPVersion1  = 0
	SNMPVersion2c = 1

	// SNMP error status codes.
	snmpErrNoError    = 0
	snmpErrNoSuchName = 2
	snmpErrReadOnly   = 4
)

var (
	ErrSNMPTooShort    = errors.New("snmp: packet too short")
	ErrSNMPTooLarge    = errors.New("snmp: packet exceeds 4096 bytes")
	ErrSNMPMalformed   = errors.New("snmp: malformed BER/ASN.1 encoding")
	ErrSNMPUnsupported = errors.New("snmp: unsupported version or PDU type")
)

// SNMPVarBind represents a single OID binding from an SNMP PDU.
type SNMPVarBind struct {
	OID string
}

// SNMPMessage represents a decoded SNMP v1/v2c request message.
type SNMPMessage struct {
	Version     int
	Community   string
	PDUType     byte
	RequestID   int32
	ErrorStatus int32
	ErrorIndex  int32
	VarBinds    []SNMPVarBind
}

// ParseSNMPMessage parses an SNMP v1/v2c BER-encoded packet into an SNMPMessage.
// It is strictly bounds-checked against truncated, oversized, or corrupted BER inputs.
func ParseSNMPMessage(data []byte) (SNMPMessage, error) {
	if len(data) < 2 {
		return SNMPMessage{}, ErrSNMPTooShort
	}
	if len(data) > MaxSNMPPacketBytes {
		return SNMPMessage{}, ErrSNMPTooLarge
	}

	tag, body, _, err := readTLV(data)
	if err != nil || tag != tagSequence {
		return SNMPMessage{}, ErrSNMPMalformed
	}

	// 1. version INTEGER
	tag, verVal, rest, err := readTLV(body)
	if err != nil || tag != tagInteger {
		return SNMPMessage{}, ErrSNMPMalformed
	}
	ver, err := decodeInt32(verVal)
	if err != nil {
		return SNMPMessage{}, ErrSNMPMalformed
	}
	if ver != SNMPVersion1 && ver != SNMPVersion2c {
		return SNMPMessage{}, ErrSNMPUnsupported
	}

	// 2. community OCTET STRING
	tag, commVal, rest, err := readTLV(rest)
	if err != nil || tag != tagOctetString || len(commVal) > maxCommunityLen {
		return SNMPMessage{}, ErrSNMPMalformed
	}
	community := string(commVal)

	// 3. PDU (GetRequest 0xA0, GetNextRequest 0xA1, SetRequest 0xA3)
	pduTag, pduBody, _, err := readTLV(rest)
	if err != nil {
		return SNMPMessage{}, ErrSNMPMalformed
	}
	if pduTag != PDUGetRequest && pduTag != PDUGetNextRequest && pduTag != PDUSetRequest {
		return SNMPMessage{}, ErrSNMPUnsupported
	}

	// 3a. request-id INTEGER
	tag, reqIDVal, pduRest, err := readTLV(pduBody)
	if err != nil || tag != tagInteger {
		return SNMPMessage{}, ErrSNMPMalformed
	}
	reqID, err := decodeInt32(reqIDVal)
	if err != nil {
		return SNMPMessage{}, ErrSNMPMalformed
	}

	// 3b. error-status INTEGER
	tag, errStatVal, pduRest, err := readTLV(pduRest)
	if err != nil || tag != tagInteger {
		return SNMPMessage{}, ErrSNMPMalformed
	}
	errStatus, err := decodeInt32(errStatVal)
	if err != nil {
		return SNMPMessage{}, ErrSNMPMalformed
	}

	// 3c. error-index INTEGER
	tag, errIdxVal, pduRest, err := readTLV(pduRest)
	if err != nil || tag != tagInteger {
		return SNMPMessage{}, ErrSNMPMalformed
	}
	errIndex, err := decodeInt32(errIdxVal)
	if err != nil {
		return SNMPMessage{}, ErrSNMPMalformed
	}

	// 3d. variable-bindings SEQUENCE
	tag, vbList, _, err := readTLV(pduRest)
	if err != nil || tag != tagSequence {
		return SNMPMessage{}, ErrSNMPMalformed
	}

	var varBinds []SNMPVarBind
	for len(vbList) > 0 {
		if len(varBinds) >= maxSNMPVarBinds {
			return SNMPMessage{}, ErrSNMPMalformed
		}
		var vbBody []byte
		tag, vbBody, vbList, err = readTLV(vbList)
		if err != nil || tag != tagSequence {
			return SNMPMessage{}, ErrSNMPMalformed
		}
		var oidBytes, valRest []byte
		tag, oidBytes, valRest, err = readTLV(vbBody)
		if err != nil || tag != tagObjectID {
			return SNMPMessage{}, ErrSNMPMalformed
		}
		oid, err := decodeOID(oidBytes)
		if err != nil {
			return SNMPMessage{}, ErrSNMPMalformed
		}
		// Validate that the value TLV is present and well-formed.
		if _, _, _, err := readTLV(valRest); err != nil {
			return SNMPMessage{}, ErrSNMPMalformed
		}
		varBinds = append(varBinds, SNMPVarBind{OID: oid})
	}

	return SNMPMessage{
		Version:     int(ver),
		Community:   community,
		PDUType:     pduTag,
		RequestID:   reqID,
		ErrorStatus: errStatus,
		ErrorIndex:  errIndex,
		VarBinds:    varBinds,
	}, nil
}

// readTLV reads a single BER Tag-Length-Value element from b.
func readTLV(b []byte) (tag byte, val []byte, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, ErrSNMPMalformed
	}
	tag = b[0]
	lByte := b[1]
	pos := 2
	var length int
	if lByte&0x80 == 0 {
		length = int(lByte)
	} else {
		numBytes := int(lByte & 0x7F)
		// Reject indefinite length (0) or overly large length fields (> 4 bytes).
		if numBytes == 0 || numBytes > 4 || pos+numBytes > len(b) {
			return 0, nil, nil, ErrSNMPMalformed
		}
		for i := 0; i < numBytes; i++ {
			length = (length << 8) | int(b[pos+i])
		}
		pos += numBytes
	}
	if length < 0 || length > len(b)-pos {
		return 0, nil, nil, ErrSNMPMalformed
	}
	return tag, b[pos : pos+length], b[pos+length:], nil
}

func decodeInt32(b []byte) (int32, error) {
	if len(b) == 0 || len(b) > 4 {
		return 0, ErrSNMPMalformed
	}
	var v int32
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range b {
		v = (v << 8) | int32(x)
	}
	return v, nil
}

func decodeOID(b []byte) (string, error) {
	if len(b) == 0 {
		return "", ErrSNMPMalformed
	}
	first := int(b[0]) / 40
	second := int(b[0]) % 40
	if first > 2 {
		first = 2
		second = int(b[0]) - 80
	}
	arcs := make([]string, 0, 12)
	arcs = append(arcs, strconv.Itoa(first), strconv.Itoa(second))

	i := 1
	for i < len(b) {
		if len(arcs) >= maxSNMPOIDArcs {
			return "", ErrSNMPMalformed
		}
		var val uint32
		bytesRead := 0
		for {
			if i >= len(b) || bytesRead >= 5 {
				return "", ErrSNMPMalformed
			}
			x := b[i]
			i++
			bytesRead++
			if val > (1<<25)-1 {
				return "", ErrSNMPMalformed
			}
			val = (val << 7) | uint32(x&0x7F)
			if x&0x80 == 0 {
				break
			}
		}
		arcs = append(arcs, strconv.FormatUint(uint64(val), 10))
	}
	return strings.Join(arcs, "."), nil
}

// --- BER Encoder for SNMP GetResponse ---

type mibEntry struct {
	oid    string
	valTLV []byte
}

func encodeTLV(tag byte, val []byte) []byte {
	l := len(val)
	var hdr []byte
	switch {
	case l < 0x80:
		hdr = []byte{tag, byte(l)}
	case l < 0x100:
		hdr = []byte{tag, 0x81, byte(l)}
	default:
		hdr = []byte{tag, 0x82, byte(l >> 8), byte(l)}
	}
	out := make([]byte, 0, len(hdr)+l)
	out = append(out, hdr...)
	out = append(out, val...)
	return out
}

func encodeInt32(v int32) []byte {
	var raw [4]byte
	raw[0] = byte(v >> 24)
	raw[1] = byte(v >> 16)
	raw[2] = byte(v >> 8)
	raw[3] = byte(v)
	start := 0
	for start < 3 {
		if raw[start] == 0x00 && raw[start+1]&0x80 == 0 {
			start++
		} else if raw[start] == 0xFF && raw[start+1]&0x80 != 0 {
			start++
		} else {
			break
		}
	}
	return encodeTLV(tagInteger, raw[start:])
}

func encodeTimeTicks(ticks uint32) []byte {
	var raw [5]byte
	raw[0] = 0
	raw[1] = byte(ticks >> 24)
	raw[2] = byte(ticks >> 16)
	raw[3] = byte(ticks >> 8)
	raw[4] = byte(ticks)
	start := 1
	for start < 4 && raw[start] == 0 {
		start++
	}
	if raw[start]&0x80 != 0 {
		start--
	}
	return encodeTLV(tagTimeTicks, raw[start:])
}

func encodeOID(oid string) []byte {
	parts := strings.Split(oid, ".")
	if len(parts) < 2 {
		return encodeTLV(tagObjectID, []byte{0})
	}
	a, _ := strconv.Atoi(parts[0])
	b, _ := strconv.Atoi(parts[1])
	var buf []byte
	buf = append(buf, byte(a*40+b))
	for _, p := range parts[2:] {
		v, _ := strconv.ParseUint(p, 10, 32)
		if v == 0 {
			buf = append(buf, 0)
			continue
		}
		var tmp [5]byte
		n := 0
		for v > 0 {
			tmp[n] = byte(v & 0x7F)
			v >>= 7
			n++
		}
		for i := n - 1; i >= 0; i-- {
			b := tmp[i]
			if i > 0 {
				b |= 0x80
			}
			buf = append(buf, b)
		}
	}
	return encodeTLV(tagObjectID, buf)
}

func buildSNMPGetResponse(req SNMPMessage, mib []mibEntry) []byte {
	var (
		errStatus int32 = snmpErrNoError
		errIndex  int32
		vbs       []byte
	)

	if req.PDUType == PDUSetRequest {
		errStatus = snmpErrReadOnly
		if len(req.VarBinds) > 0 {
			errIndex = 1
		}
		for _, vb := range req.VarBinds {
			item := append(encodeOID(vb.OID), encodeTLV(tagNull, nil)...)
			vbs = append(vbs, encodeTLV(tagSequence, item)...)
		}
	} else {
		for idx, vb := range req.VarBinds {
			var found *mibEntry
			if req.PDUType == PDUGetNextRequest {
				found = findNextMIB(mib, vb.OID)
			} else {
				found = findExactMIB(mib, vb.OID)
			}

			if found != nil {
				item := append(encodeOID(found.oid), found.valTLV...)
				vbs = append(vbs, encodeTLV(tagSequence, item)...)
			} else if req.Version == SNMPVersion2c {
				missTag := tagNoSuchObject
				if req.PDUType == PDUGetNextRequest {
					missTag = tagEndOfMibView
				}
				item := append(encodeOID(vb.OID), encodeTLV(missTag, nil)...)
				vbs = append(vbs, encodeTLV(tagSequence, item)...)
			} else {
				if errStatus == snmpErrNoError {
					errStatus = snmpErrNoSuchName
					errIndex = int32(idx + 1)
				}
				item := append(encodeOID(vb.OID), encodeTLV(tagNull, nil)...)
				vbs = append(vbs, encodeTLV(tagSequence, item)...)
			}
		}
	}

	var pduContent []byte
	pduContent = append(pduContent, encodeInt32(req.RequestID)...)
	pduContent = append(pduContent, encodeInt32(errStatus)...)
	pduContent = append(pduContent, encodeInt32(errIndex)...)
	pduContent = append(pduContent, encodeTLV(tagSequence, vbs)...)

	var msgContent []byte
	msgContent = append(msgContent, encodeInt32(int32(req.Version))...)
	msgContent = append(msgContent, encodeTLV(tagOctetString, []byte(req.Community))...)
	msgContent = append(msgContent, encodeTLV(PDUGetResponse, pduContent)...)

	return encodeTLV(tagSequence, msgContent)
}

func findExactMIB(mib []mibEntry, oid string) *mibEntry {
	for i := range mib {
		if mib[i].oid == oid {
			return &mib[i]
		}
	}
	return nil
}

func findNextMIB(mib []mibEntry, oid string) *mibEntry {
	for i := range mib {
		if compareOID(mib[i].oid, oid) > 0 {
			return &mib[i]
		}
	}
	return nil
}

func compareOID(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		va, _ := strconv.Atoi(pa[i])
		vb, _ := strconv.Atoi(pb[i])
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func snmpPDUTypeName(t byte) string {
	switch t {
	case PDUGetRequest:
		return "GetRequest"
	case PDUGetNextRequest:
		return "GetNextRequest"
	case PDUGetResponse:
		return "GetResponse"
	case PDUSetRequest:
		return "SetRequest"
	default:
		return "Unknown"
	}
}

func communityClass(c string) string {
	switch strings.ToLower(c) {
	case "public":
		return "public"
	case "private":
		return "private"
	default:
		return "other"
	}
}
