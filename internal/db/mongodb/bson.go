package mongodb

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxBSONSize is the hard upper bound on a decoded BSON document (1 MiB).
	MaxBSONSize = 1 << 20
	// MaxBSONDepth is the maximum allowed nesting depth for documents and arrays.
	MaxBSONDepth = 16
	// MaxBSONElements caps the total elements decoded across a single BSON tree.
	MaxBSONElements = 8192
)

// BSON element type bytes.
const (
	bsonTypeDouble     byte = 0x01
	bsonTypeString     byte = 0x02
	bsonTypeDocument   byte = 0x03
	bsonTypeArray      byte = 0x04
	bsonTypeBinary     byte = 0x05
	bsonTypeUndefined  byte = 0x06
	bsonTypeObjectID   byte = 0x07
	bsonTypeBool       byte = 0x08
	bsonTypeDateTime   byte = 0x09
	bsonTypeNull       byte = 0x0A
	bsonTypeRegex      byte = 0x0B
	bsonTypeDBPointer  byte = 0x0C
	bsonTypeJSCode     byte = 0x0D
	bsonTypeSymbol     byte = 0x0E
	bsonTypeJSCodeScp  byte = 0x0F
	bsonTypeInt32      byte = 0x10
	bsonTypeTimestamp  byte = 0x11
	bsonTypeInt64      byte = 0x12
	bsonTypeDecimal128 byte = 0x13
	bsonTypeMinKey     byte = 0xFF
	bsonTypeMaxKey     byte = 0x7F
)

var (
	ErrBSONTooSmall   = errors.New("bson: document too small")
	ErrBSONTooLarge   = errors.New("bson: document exceeds max size")
	ErrBSONDepthLimit = errors.New("bson: nesting depth limit exceeded")
	ErrBSONMalformed  = errors.New("bson: malformed document")
	ErrBSONElemLimit  = errors.New("bson: element count limit exceeded")
)

// BSONElem represents a single ordered key-value pair in a BSON document.
type BSONElem struct {
	Key   string
	Value any
}

// BSONDoc is an ordered BSON document.
type BSONDoc []BSONElem

// BSONArray is a BSON array value.
type BSONArray []any

// BSONBinary is a BSON binary value with a subtype byte.
type BSONBinary struct {
	Subtype byte
	Data    []byte
}

// BSONObjectID is a 12-byte MongoDB ObjectId.
type BSONObjectID [12]byte

// BSONTimestamp is a BSON internal timestamp (increment + unix seconds).
type BSONTimestamp struct {
	Increment uint32
	Timestamp uint32
}

// BSONRegex is a BSON regular expression value.
type BSONRegex struct {
	Pattern string
	Options string
}

// BSONDecimal128 is a raw 16-byte IEEE 754-2008 decimal128 value.
type BSONDecimal128 [16]byte

// Get returns the first value matching key (case-sensitive).
func (d BSONDoc) Get(key string) (any, bool) {
	for _, e := range d {
		if e.Key == key {
			return e.Value, true
		}
	}
	return nil, false
}

// GetFold returns the first value matching key (case-insensitive).
func (d BSONDoc) GetFold(key string) (any, bool) {
	for _, e := range d {
		if strings.EqualFold(e.Key, key) {
			return e.Value, true
		}
	}
	return nil, false
}

// GetString returns the string value for key, or empty string if absent/non-string.
func (d BSONDoc) GetString(key string) string {
	v, ok := d.Get(key)
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

// GetStringFold returns the string value for key (case-insensitive).
func (d BSONDoc) GetStringFold(key string) string {
	v, ok := d.GetFold(key)
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

// GetInt returns an integer representation of numeric values for key.
func (d BSONDoc) GetInt(key string) (int64, bool) {
	v, ok := d.Get(key)
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	default:
		return 0, false
	}
}

// FirstKey returns the key of the first element in the document, or "".
func (d BSONDoc) FirstKey() string {
	if len(d) == 0 {
		return ""
	}
	return d[0].Key
}

// DecodeBSON decodes a single BSON document from data with strict bounds,
// size (1 MiB), and nesting depth (16) limits. It never panics on malformed input.
func DecodeBSON(data []byte) (BSONDoc, error) {
	if len(data) < 5 {
		return nil, ErrBSONTooSmall
	}
	if len(data) > MaxBSONSize {
		return nil, ErrBSONTooLarge
	}
	docLen := int32(binary.LittleEndian.Uint32(data[0:4]))
	if docLen < 5 {
		return nil, ErrBSONTooSmall
	}
	if int(docLen) > MaxBSONSize {
		return nil, ErrBSONTooLarge
	}
	if int(docLen) != len(data) {
		return nil, ErrBSONMalformed
	}
	elemCount := 0
	doc, err := decodeDoc(data, 0, &elemCount)
	if err != nil {
		return nil, err
	}
	return doc, nil
}

// decodeBSONPrefix decodes a single BSON document starting at the beginning of data
// and returns the decoded document along with the number of bytes consumed.
func decodeBSONPrefix(data []byte) (BSONDoc, int, error) {
	if len(data) < 5 {
		return nil, 0, ErrBSONTooSmall
	}
	docLen := int32(binary.LittleEndian.Uint32(data[0:4]))
	if docLen < 5 {
		return nil, 0, ErrBSONTooSmall
	}
	if int(docLen) > MaxBSONSize {
		return nil, 0, ErrBSONTooLarge
	}
	if int(docLen) > len(data) {
		return nil, 0, ErrBSONMalformed
	}
	elemCount := 0
	doc, err := decodeDoc(data[:docLen], 0, &elemCount)
	if err != nil {
		return nil, 0, err
	}
	return doc, int(docLen), nil
}

func decodeDoc(b []byte, depth int, elemCount *int) (BSONDoc, error) {
	if depth > MaxBSONDepth {
		return nil, ErrBSONDepthLimit
	}
	if len(b) < 5 {
		return nil, ErrBSONTooSmall
	}
	if len(b) > MaxBSONSize {
		return nil, ErrBSONTooLarge
	}
	docLen := int32(binary.LittleEndian.Uint32(b[0:4]))
	if int(docLen) != len(b) {
		return nil, ErrBSONMalformed
	}
	if b[len(b)-1] != 0x00 {
		return nil, ErrBSONMalformed
	}

	var doc BSONDoc
	off := 4
	end := len(b) - 1 // final byte must be 0x00 terminator
	for off < end {
		*elemCount++
		if *elemCount > MaxBSONElements {
			return nil, ErrBSONElemLimit
		}

		elemType := b[off]
		off++

		key, nextOff, err := readCString(b, off, end)
		if err != nil {
			return nil, err
		}
		off = nextOff

		val, valEnd, err := decodeValue(elemType, b, off, end, depth, elemCount)
		if err != nil {
			return nil, err
		}
		off = valEnd

		doc = append(doc, BSONElem{Key: key, Value: val})
	}
	if off != end {
		return nil, ErrBSONMalformed
	}
	return doc, nil
}

func decodeValue(elemType byte, b []byte, off, end, depth int, elemCount *int) (any, int, error) {
	rem := end - off
	switch elemType {
	case bsonTypeDouble:
		if rem < 8 {
			return nil, 0, ErrBSONMalformed
		}
		bits := binary.LittleEndian.Uint64(b[off : off+8])
		return math.Float64frombits(bits), off + 8, nil

	case bsonTypeString, bsonTypeJSCode, bsonTypeSymbol:
		if rem < 5 {
			return nil, 0, ErrBSONMalformed
		}
		slen := int32(binary.LittleEndian.Uint32(b[off : off+4]))
		off += 4
		if slen < 1 || int(slen) > end-off {
			return nil, 0, ErrBSONMalformed
		}
		if b[off+int(slen)-1] != 0x00 {
			return nil, 0, ErrBSONMalformed
		}
		s := string(b[off : off+int(slen)-1])
		return s, off + int(slen), nil

	case bsonTypeDocument:
		if rem < 5 {
			return nil, 0, ErrBSONMalformed
		}
		subLen := int32(binary.LittleEndian.Uint32(b[off : off+4]))
		if subLen < 5 || int(subLen) > rem {
			return nil, 0, ErrBSONMalformed
		}
		sub, err := decodeDoc(b[off:off+int(subLen)], depth+1, elemCount)
		if err != nil {
			return nil, 0, err
		}
		return sub, off + int(subLen), nil

	case bsonTypeArray:
		if rem < 5 {
			return nil, 0, ErrBSONMalformed
		}
		subLen := int32(binary.LittleEndian.Uint32(b[off : off+4]))
		if subLen < 5 || int(subLen) > rem {
			return nil, 0, ErrBSONMalformed
		}
		sub, err := decodeDoc(b[off:off+int(subLen)], depth+1, elemCount)
		if err != nil {
			return nil, 0, err
		}
		arr := make(BSONArray, len(sub))
		for i, e := range sub {
			arr[i] = e.Value
		}
		return arr, off + int(subLen), nil

	case bsonTypeBinary:
		if rem < 5 {
			return nil, 0, ErrBSONMalformed
		}
		blen := int32(binary.LittleEndian.Uint32(b[off : off+4]))
		off += 4
		subtype := b[off]
		off++
		if blen < 0 || int(blen) > end-off {
			return nil, 0, ErrBSONMalformed
		}
		cp := make([]byte, blen)
		copy(cp, b[off:off+int(blen)])
		return BSONBinary{Subtype: subtype, Data: cp}, off + int(blen), nil

	case bsonTypeUndefined, bsonTypeNull, bsonTypeMinKey, bsonTypeMaxKey:
		return nil, off, nil

	case bsonTypeObjectID:
		if rem < 12 {
			return nil, 0, ErrBSONMalformed
		}
		var oid BSONObjectID
		copy(oid[:], b[off:off+12])
		return oid, off + 12, nil

	case bsonTypeBool:
		if rem < 1 {
			return nil, 0, ErrBSONMalformed
		}
		v := b[off]
		if v != 0 && v != 1 {
			return nil, 0, ErrBSONMalformed
		}
		return v == 1, off + 1, nil

	case bsonTypeDateTime:
		if rem < 8 {
			return nil, 0, ErrBSONMalformed
		}
		ms := int64(binary.LittleEndian.Uint64(b[off : off+8]))
		return time.UnixMilli(ms).UTC(), off + 8, nil

	case bsonTypeRegex:
		pat, nextOff, err := readCString(b, off, end)
		if err != nil {
			return nil, 0, err
		}
		opts, nextOff2, err := readCString(b, nextOff, end)
		if err != nil {
			return nil, 0, err
		}
		return BSONRegex{Pattern: pat, Options: opts}, nextOff2, nil

	case bsonTypeDBPointer:
		if rem < 5 {
			return nil, 0, ErrBSONMalformed
		}
		slen := int32(binary.LittleEndian.Uint32(b[off : off+4]))
		off += 4
		if slen < 1 || int(slen) > end-off || end-off-int(slen) < 12 {
			return nil, 0, ErrBSONMalformed
		}
		if b[off+int(slen)-1] != 0x00 {
			return nil, 0, ErrBSONMalformed
		}
		ns := string(b[off : off+int(slen)-1])
		off += int(slen) + 12
		return ns, off, nil

	case bsonTypeJSCodeScp:
		if rem < 4 {
			return nil, 0, ErrBSONMalformed
		}
		totalLen := int32(binary.LittleEndian.Uint32(b[off : off+4]))
		if totalLen < 14 || int(totalLen) > rem {
			return nil, 0, ErrBSONMalformed
		}
		scopeEnd := off + int(totalLen)
		cur := off + 4
		slen := int32(binary.LittleEndian.Uint32(b[cur : cur+4]))
		cur += 4
		if slen < 1 || int(slen) > scopeEnd-cur {
			return nil, 0, ErrBSONMalformed
		}
		if b[cur+int(slen)-1] != 0x00 {
			return nil, 0, ErrBSONMalformed
		}
		code := string(b[cur : cur+int(slen)-1])
		cur += int(slen)
		if scopeEnd-cur < 5 {
			return nil, 0, ErrBSONMalformed
		}
		if _, err := decodeDoc(b[cur:scopeEnd], depth+1, elemCount); err != nil {
			return nil, 0, err
		}
		return code, scopeEnd, nil

	case bsonTypeInt32:
		if rem < 4 {
			return nil, 0, ErrBSONMalformed
		}
		v := int32(binary.LittleEndian.Uint32(b[off : off+4]))
		return v, off + 4, nil

	case bsonTypeTimestamp:
		if rem < 8 {
			return nil, 0, ErrBSONMalformed
		}
		inc := binary.LittleEndian.Uint32(b[off : off+4])
		ts := binary.LittleEndian.Uint32(b[off+4 : off+8])
		return BSONTimestamp{Increment: inc, Timestamp: ts}, off + 8, nil

	case bsonTypeInt64:
		if rem < 8 {
			return nil, 0, ErrBSONMalformed
		}
		v := int64(binary.LittleEndian.Uint64(b[off : off+8]))
		return v, off + 8, nil

	case bsonTypeDecimal128:
		if rem < 16 {
			return nil, 0, ErrBSONMalformed
		}
		var d BSONDecimal128
		copy(d[:], b[off:off+16])
		return d, off + 16, nil

	default:
		return nil, 0, ErrBSONMalformed
	}
}

func readCString(b []byte, off, end int) (string, int, error) {
	if off >= end {
		return "", 0, ErrBSONMalformed
	}
	idx := bytes.IndexByte(b[off:end], 0x00)
	if idx < 0 {
		return "", 0, ErrBSONMalformed
	}
	return string(b[off : off+idx]), off + idx + 1, nil
}

// EncodeBSON encodes a BSONDoc into wire-format BSON bytes.
func EncodeBSON(doc BSONDoc) []byte {
	var buf bytes.Buffer
	encodeDoc(&buf, doc, 0)
	return buf.Bytes()
}

func encodeDoc(buf *bytes.Buffer, doc BSONDoc, depth int) {
	start := buf.Len()
	// Reserve 4 bytes for document length.
	buf.Write([]byte{0, 0, 0, 0})

	if depth <= MaxBSONDepth {
		for _, elem := range doc {
			encodeElem(buf, elem.Key, elem.Value, depth)
		}
	}
	buf.WriteByte(0x00)

	total := buf.Len() - start
	raw := buf.Bytes()
	binary.LittleEndian.PutUint32(raw[start:start+4], uint32(total))
}

func writeCString(buf *bytes.Buffer, s string) {
	// Strip embedded NULs so encoded BSON is always structurally valid.
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	buf.WriteString(s)
	buf.WriteByte(0x00)
}

func encodeElem(buf *bytes.Buffer, key string, val any, depth int) {
	var tmp8 [8]byte
	switch v := val.(type) {
	case nil:
		buf.WriteByte(bsonTypeNull)
		writeCString(buf, key)

	case float64:
		buf.WriteByte(bsonTypeDouble)
		writeCString(buf, key)
		binary.LittleEndian.PutUint64(tmp8[:], math.Float64bits(v))
		buf.Write(tmp8[:])

	case float32:
		buf.WriteByte(bsonTypeDouble)
		writeCString(buf, key)
		binary.LittleEndian.PutUint64(tmp8[:], math.Float64bits(float64(v)))
		buf.Write(tmp8[:])

	case string:
		buf.WriteByte(bsonTypeString)
		writeCString(buf, key)
		binary.LittleEndian.PutUint32(tmp8[:4], uint32(len(v)+1))
		buf.Write(tmp8[:4])
		buf.WriteString(v)
		buf.WriteByte(0x00)

	case BSONDoc:
		buf.WriteByte(bsonTypeDocument)
		writeCString(buf, key)
		encodeDoc(buf, v, depth+1)

	case BSONArray:
		buf.WriteByte(bsonTypeArray)
		writeCString(buf, key)
		arrDoc := make(BSONDoc, len(v))
		for i, item := range v {
			arrDoc[i] = BSONElem{Key: strconv.Itoa(i), Value: item}
		}
		encodeDoc(buf, arrDoc, depth+1)

	case []any:
		buf.WriteByte(bsonTypeArray)
		writeCString(buf, key)
		arrDoc := make(BSONDoc, len(v))
		for i, item := range v {
			arrDoc[i] = BSONElem{Key: strconv.Itoa(i), Value: item}
		}
		encodeDoc(buf, arrDoc, depth+1)

	case []string:
		buf.WriteByte(bsonTypeArray)
		writeCString(buf, key)
		arrDoc := make(BSONDoc, len(v))
		for i, item := range v {
			arrDoc[i] = BSONElem{Key: strconv.Itoa(i), Value: item}
		}
		encodeDoc(buf, arrDoc, depth+1)

	case []BSONDoc:
		buf.WriteByte(bsonTypeArray)
		writeCString(buf, key)
		arrDoc := make(BSONDoc, len(v))
		for i, item := range v {
			arrDoc[i] = BSONElem{Key: strconv.Itoa(i), Value: item}
		}
		encodeDoc(buf, arrDoc, depth+1)

	case BSONBinary:
		buf.WriteByte(bsonTypeBinary)
		writeCString(buf, key)
		binary.LittleEndian.PutUint32(tmp8[:4], uint32(len(v.Data)))
		buf.Write(tmp8[:4])
		buf.WriteByte(v.Subtype)
		buf.Write(v.Data)

	case []byte:
		buf.WriteByte(bsonTypeBinary)
		writeCString(buf, key)
		binary.LittleEndian.PutUint32(tmp8[:4], uint32(len(v)))
		buf.Write(tmp8[:4])
		buf.WriteByte(0x00)
		buf.Write(v)

	case BSONObjectID:
		buf.WriteByte(bsonTypeObjectID)
		writeCString(buf, key)
		buf.Write(v[:])

	case bool:
		buf.WriteByte(bsonTypeBool)
		writeCString(buf, key)
		if v {
			buf.WriteByte(1)
		} else {
			buf.WriteByte(0)
		}

	case time.Time:
		buf.WriteByte(bsonTypeDateTime)
		writeCString(buf, key)
		binary.LittleEndian.PutUint64(tmp8[:], uint64(v.UTC().UnixMilli()))
		buf.Write(tmp8[:])

	case BSONRegex:
		buf.WriteByte(bsonTypeRegex)
		writeCString(buf, key)
		writeCString(buf, v.Pattern)
		writeCString(buf, v.Options)

	case int32:
		buf.WriteByte(bsonTypeInt32)
		writeCString(buf, key)
		binary.LittleEndian.PutUint32(tmp8[:4], uint32(v))
		buf.Write(tmp8[:4])

	case int:
		if v >= math.MinInt32 && v <= math.MaxInt32 {
			buf.WriteByte(bsonTypeInt32)
			writeCString(buf, key)
			binary.LittleEndian.PutUint32(tmp8[:4], uint32(int32(v)))
			buf.Write(tmp8[:4])
		} else {
			buf.WriteByte(bsonTypeInt64)
			writeCString(buf, key)
			binary.LittleEndian.PutUint64(tmp8[:], uint64(int64(v)))
			buf.Write(tmp8[:])
		}

	case int64:
		buf.WriteByte(bsonTypeInt64)
		writeCString(buf, key)
		binary.LittleEndian.PutUint64(tmp8[:], uint64(v))
		buf.Write(tmp8[:])

	case BSONTimestamp:
		buf.WriteByte(bsonTypeTimestamp)
		writeCString(buf, key)
		binary.LittleEndian.PutUint32(tmp8[:4], v.Increment)
		binary.LittleEndian.PutUint32(tmp8[4:8], v.Timestamp)
		buf.Write(tmp8[:])

	case BSONDecimal128:
		buf.WriteByte(bsonTypeDecimal128)
		writeCString(buf, key)
		buf.Write(v[:])

	default:
		s := fmt.Sprint(v)
		buf.WriteByte(bsonTypeString)
		writeCString(buf, key)
		binary.LittleEndian.PutUint32(tmp8[:4], uint32(len(s)+1))
		buf.Write(tmp8[:4])
		buf.WriteString(s)
		buf.WriteByte(0x00)
	}
}

// toJSONMap converts a BSONDoc to a JSON-marshalable representation for telemetry/forensics.
func (d BSONDoc) toJSONMap(depth int) map[string]any {
	if depth > MaxBSONDepth {
		return map[string]any{"_truncated": true}
	}
	out := make(map[string]any, len(d))
	for _, e := range d {
		out[e.Key] = bsonValToJSON(e.Value, depth+1)
	}
	return out
}

func bsonValToJSON(v any, depth int) any {
	if depth > MaxBSONDepth {
		return "..."
	}
	switch x := v.(type) {
	case BSONDoc:
		return x.toJSONMap(depth)
	case BSONArray:
		arr := make([]any, 0, min(len(x), 64))
		for i := 0; i < len(x) && i < 64; i++ {
			arr = append(arr, bsonValToJSON(x[i], depth+1))
		}
		return arr
	case BSONBinary:
		if len(x.Data) <= 128 {
			return string(x.Data)
		}
		return hex.EncodeToString(x.Data[:64]) + "..."
	case BSONObjectID:
		return hex.EncodeToString(x[:])
	case BSONRegex:
		return "/" + x.Pattern + "/" + x.Options
	case BSONTimestamp:
		return fmt.Sprintf("Timestamp(%d,%d)", x.Timestamp, x.Increment)
	case BSONDecimal128:
		return hex.EncodeToString(x[:])
	case time.Time:
		return x.UTC().Format(time.RFC3339)
	default:
		return v
	}
}

// ToSummaryJSON serializes the document to compact JSON truncated to maxLen bytes.
func (d BSONDoc) ToSummaryJSON(maxLen int) string {
	b, err := json.Marshal(d.toJSONMap(0))
	if err != nil {
		return "{}"
	}
	if maxLen > 0 && len(b) > maxLen {
		return string(b[:maxLen]) + "..."
	}
	return string(b)
}
