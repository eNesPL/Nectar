package mongodb

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	opReply      int32 = 1
	opQuery      int32 = 2004
	opCompressed int32 = 2012
	opMsg        int32 = 2013

	wireHeaderLen  = 16
	maxWireMsgSize = 2 << 20 // 2 MiB hard wire message limit

	opMsgFlagChecksumPresent uint32 = 1 << 0
)

var (
	ErrWireTooSmall    = errors.New("mongodb: wire message too small")
	ErrWireTooLarge    = errors.New("mongodb: wire message exceeds max size")
	ErrWireUnsupported = errors.New("mongodb: unsupported opcode")
	ErrWireMalformed   = errors.New("mongodb: malformed wire message")
)

type wireHeader struct {
	MessageLength int32
	RequestID     int32
	ResponseTo    int32
	OpCode        int32
}

type wireMessage struct {
	Header wireHeader
	Body   []byte
}

func readWireMessage(r io.Reader) (*wireMessage, error) {
	var hdrBuf [wireHeaderLen]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return nil, err
	}
	hdr := wireHeader{
		MessageLength: int32(binary.LittleEndian.Uint32(hdrBuf[0:4])),
		RequestID:     int32(binary.LittleEndian.Uint32(hdrBuf[4:8])),
		ResponseTo:    int32(binary.LittleEndian.Uint32(hdrBuf[8:12])),
		OpCode:        int32(binary.LittleEndian.Uint32(hdrBuf[12:16])),
	}
	if hdr.MessageLength < wireHeaderLen {
		return nil, ErrWireTooSmall
	}
	if int(hdr.MessageLength) > maxWireMsgSize {
		return nil, ErrWireTooLarge
	}

	bodyLen := int(hdr.MessageLength) - wireHeaderLen
	body := make([]byte, bodyLen)
	if bodyLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
	}
	return &wireMessage{Header: hdr, Body: body}, nil
}

// parseOpMsg parses an OP_MSG body into its primary kind-0 BSON command document
// and optional kind-1 document sequences keyed by sequence identifier.
func parseOpMsg(body []byte) (BSONDoc, map[string][]BSONDoc, error) {
	if len(body) < 5 {
		return nil, nil, ErrWireMalformed
	}
	flags := binary.LittleEndian.Uint32(body[0:4])
	end := len(body)
	if flags&opMsgFlagChecksumPresent != 0 {
		if end < 9 {
			return nil, nil, ErrWireMalformed
		}
		end -= 4 // trailing CRC32C checksum
	}

	var (
		cmdDoc  BSONDoc
		hasBody bool
		seqs    map[string][]BSONDoc
	)
	off := 4
	for off < end {
		kind := body[off]
		off++
		switch kind {
		case 0:
			doc, n, err := decodeBSONPrefix(body[off:end])
			if err != nil {
				return nil, nil, err
			}
			cmdDoc = doc
			hasBody = true
			off += n

		case 1:
			if end-off < 4 {
				return nil, nil, ErrWireMalformed
			}
			seqSize := int32(binary.LittleEndian.Uint32(body[off : off+4]))
			if seqSize < 5 || int(seqSize) > end-off {
				return nil, nil, ErrWireMalformed
			}
			seqEnd := off + int(seqSize)
			cur := off + 4
			ident, nextOff, err := readCString(body, cur, seqEnd)
			if err != nil {
				return nil, nil, ErrWireMalformed
			}
			cur = nextOff
			var docs []BSONDoc
			for cur < seqEnd {
				d, n, err := decodeBSONPrefix(body[cur:seqEnd])
				if err != nil {
					return nil, nil, err
				}
				docs = append(docs, d)
				cur += n
			}
			if seqs == nil {
				seqs = make(map[string][]BSONDoc)
			}
			seqs[ident] = append(seqs[ident], docs...)
			off = seqEnd

		default:
			return nil, nil, ErrWireMalformed
		}
	}
	if !hasBody {
		return nil, nil, ErrWireMalformed
	}
	return cmdDoc, seqs, nil
}

// parseOpQuery parses a legacy OP_QUERY body (e.g. admin.$cmd {isMaster: 1}).
func parseOpQuery(body []byte) (string, BSONDoc, error) {
	if len(body) < 17 {
		return "", nil, ErrWireMalformed
	}
	// flags (4 bytes)
	off := 4
	fullColl, nextOff, err := readCString(body, off, len(body))
	if err != nil {
		return "", nil, ErrWireMalformed
	}
	off = nextOff
	// numberToSkip (4) + numberToReturn (4)
	if len(body)-off < 8+5 {
		return "", nil, ErrWireMalformed
	}
	off += 8

	queryDoc, _, err := decodeBSONPrefix(body[off:])
	if err != nil {
		return "", nil, err
	}
	return fullColl, queryDoc, nil
}

// writeOpMsgReply encodes and writes an OP_MSG (2013) section-0 reply.
func writeOpMsgReply(w io.Writer, reqID, respTo int32, doc BSONDoc) (int, error) {
	payload := EncodeBSON(doc)
	totalLen := wireHeaderLen + 4 + 1 + len(payload)

	pkt := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint32(pkt[4:8], uint32(reqID))
	binary.LittleEndian.PutUint32(pkt[8:12], uint32(respTo))
	binary.LittleEndian.PutUint32(pkt[12:16], uint32(opMsg))
	// flagBits = 0
	binary.LittleEndian.PutUint32(pkt[16:20], 0)
	// section kind = 0 (Body)
	pkt[20] = 0x00
	copy(pkt[21:], payload)

	return w.Write(pkt)
}

// writeOpReply encodes and writes a legacy OP_REPLY (1) containing a single document.
func writeOpReply(w io.Writer, reqID, respTo int32, doc BSONDoc) (int, error) {
	payload := EncodeBSON(doc)
	// header(16) + responseFlags(4) + cursorID(8) + startingFrom(4) + numberReturned(4) + doc
	totalLen := wireHeaderLen + 20 + len(payload)

	pkt := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint32(pkt[4:8], uint32(reqID))
	binary.LittleEndian.PutUint32(pkt[8:12], uint32(respTo))
	binary.LittleEndian.PutUint32(pkt[12:16], uint32(opReply))
	// responseFlags: AwaitCapable (8)
	binary.LittleEndian.PutUint32(pkt[16:20], 8)
	// cursorID: 0
	binary.LittleEndian.PutUint64(pkt[20:28], 0)
	// startingFrom: 0
	binary.LittleEndian.PutUint32(pkt[28:32], 0)
	// numberReturned: 1
	binary.LittleEndian.PutUint32(pkt[32:36], 1)
	copy(pkt[36:], payload)

	return w.Write(pkt)
}
