package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxPacketBytes is the RFC 1035 maximum UDP DNS message size enforced to prevent amplification.
	MaxPacketBytes = 512

	dnsHeaderSize   = 12
	maxNameLen      = 255
	maxLabelLen     = 63
	maxPointerJumps = 16

	// DNS QTYPE constants.
	TypeA    uint16 = 1
	TypeNS   uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA  uint16 = 6
	TypePTR  uint16 = 12
	TypeMX   uint16 = 15
	TypeTXT  uint16 = 16
	TypeAAAA uint16 = 28
	TypeSRV  uint16 = 33
	TypeANY  uint16 = 255

	// DNS QCLASS constants.
	ClassIN uint16 = 1

	// DNS RCODE constants.
	RCodeNoError  uint16 = 0
	RCodeFormErr  uint16 = 1
	RCodeNXDomain uint16 = 3
	RCodeRefused  uint16 = 5

	// Header flag bits.
	flagQR = 1 << 15
	flagAA = 1 << 10
	flagRD = 1 << 8
)

var (
	// Synthetic documentation-range IPv4 (RFC 5737 TEST-NET-2) returned for A queries.
	syntheticIPv4 = [4]byte{198, 51, 100, 10}

	ErrPacketTooShort = errors.New("dns: packet shorter than 12-byte header")
	ErrPacketTooLarge = errors.New("dns: packet exceeds 512-byte limit")
	ErrNotQuery       = errors.New("dns: packet has QR=1 (not a query)")
	ErrNoQuestions    = errors.New("dns: packet has QDCOUNT=0")
	ErrMalformedName  = errors.New("dns: malformed domain name")
	ErrPointerLoop    = errors.New("dns: compression pointer loop or max jumps exceeded")
)

// Query represents the parsed header and first question of an incoming DNS query.
type Query struct {
	ID      uint16
	Flags   uint16
	Opcode  uint8
	RD      bool
	QDCount uint16
	QName   string
	Labels  []string
	QType   uint16
	QClass  uint16
	QEnd    int
}

// ParseQuery decodes a raw UDP DNS query packet (max 512 bytes) with RFC 1035
// compression pointer support and loop/max-16-jump protection.
func ParseQuery(pkt []byte) (Query, error) {
	if len(pkt) < dnsHeaderSize {
		return Query{}, ErrPacketTooShort
	}
	if len(pkt) > MaxPacketBytes {
		return Query{}, ErrPacketTooLarge
	}

	id := binary.BigEndian.Uint16(pkt[0:2])
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&flagQR != 0 {
		return Query{}, ErrNotQuery
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return Query{}, ErrNoQuestions
	}

	labels, nextPos, err := parseName(pkt, dnsHeaderSize)
	if err != nil {
		return Query{}, err
	}
	if nextPos+4 > len(pkt) {
		return Query{}, ErrMalformedName
	}

	qtype := binary.BigEndian.Uint16(pkt[nextPos : nextPos+2])
	qclass := binary.BigEndian.Uint16(pkt[nextPos+2 : nextPos+4])

	return Query{
		ID:      id,
		Flags:   flags,
		Opcode:  uint8((flags >> 11) & 0x0F),
		RD:      flags&flagRD != 0,
		QDCount: qdCount,
		QName:   strings.Join(labels, "."),
		Labels:  labels,
		QType:   qtype,
		QClass:  qclass,
		QEnd:    nextPos + 4,
	}, nil
}

// parseName parses an RFC 1035 domain name starting at offset, returning lowercased labels
// and the byte offset immediately following the name in the original wire stream.
func parseName(pkt []byte, offset int) ([]string, int, error) {
	var (
		labels      []string
		visited     [maxPointerJumps]int
		jumps       int
		jumped      bool
		afterName   int
		totalLen    int
		pos         = offset
	)

	for {
		if pos >= len(pkt) {
			return nil, 0, ErrMalformedName
		}
		b := pkt[pos]
		if b == 0 {
			if !jumped {
				afterName = pos + 1
			}
			return labels, afterName, nil
		}

		tag := b & 0xC0
		switch tag {
		case 0xC0:
			// Compression pointer (2 bytes).
			if pos+1 >= len(pkt) {
				return nil, 0, ErrMalformedName
			}
			ptr := int(b&0x3F)<<8 | int(pkt[pos+1])
			if ptr >= len(pkt) || ptr == pos {
				return nil, 0, ErrPointerLoop
			}
			for i := 0; i < jumps; i++ {
				if visited[i] == ptr {
					return nil, 0, ErrPointerLoop
				}
			}
			if jumps >= maxPointerJumps {
				return nil, 0, ErrPointerLoop
			}
			visited[jumps] = ptr
			jumps++
			if !jumped {
				afterName = pos + 2
				jumped = true
			}
			pos = ptr

		case 0x00:
			l := int(b)
			if l > maxLabelLen || pos+1+l > len(pkt) {
				return nil, 0, ErrMalformedName
			}
			totalLen += l + 1
			if totalLen > maxNameLen {
				return nil, 0, ErrMalformedName
			}
			raw := pkt[pos+1 : pos+1+l]
			labels = append(labels, strings.ToLower(string(raw)))
			pos += 1 + l

		default:
			// Reserved label types (0x40, 0x80).
			return nil, 0, ErrMalformedName
		}
	}
}

// buildMinimalResponse constructs a 12-byte header-only DNS response (0 questions, 0 answers).
// Used for ANY (255) rejection and fallback to guarantee zero amplification.
func buildMinimalResponse(q Query, rcode uint16) []byte {
	resp := make([]byte, dnsHeaderSize)
	binary.BigEndian.PutUint16(resp[0:2], q.ID)
	flags := uint16(flagQR) | uint16(flagAA) | (uint16(q.Opcode) << 11) | (rcode & 0x0F)
	if q.RD {
		flags |= flagRD
	}
	// RA is always 0 (never recursive).
	binary.BigEndian.PutUint16(resp[2:4], flags)
	return resp
}

// buildNXDomainResponse constructs a minimal authoritative NXDOMAIN response echoing only
// the first question (stripped of any EDNS/additional records). Guaranteed len(resp) <= len(pkt).
func buildNXDomainResponse(pkt []byte, q Query) []byte {
	if q.QEnd < dnsHeaderSize || q.QEnd > len(pkt) || q.QEnd > MaxPacketBytes {
		return buildMinimalResponse(q, RCodeNXDomain)
	}
	resp := make([]byte, q.QEnd)
	binary.BigEndian.PutUint16(resp[0:2], q.ID)
	flags := uint16(flagQR) | uint16(flagAA) | (uint16(q.Opcode) << 11) | RCodeNXDomain
	if q.RD {
		flags |= flagRD
	}
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT=1
	copy(resp[dnsHeaderSize:], pkt[dnsHeaderSize:q.QEnd])
	return resp
}

// buildAResponse constructs an authoritative NOERROR response with a single small fixed A record
// (198.51.100.10, TTL 60). Response size is strictly q.QEnd + 16 bytes (<= len(pkt) + 16).
// If that would exceed MaxPacketBytes, it falls back to a minimal NXDOMAIN response.
func buildAResponse(pkt []byte, q Query) []byte {
	const aRecordSize = 16 // 2 (ptr) + 2 (type) + 2 (class) + 4 (ttl) + 2 (rdlen) + 4 (ipv4)
	if q.QEnd < dnsHeaderSize || q.QEnd > len(pkt) || q.QEnd+aRecordSize > MaxPacketBytes {
		return buildMinimalResponse(q, RCodeNXDomain)
	}

	resp := make([]byte, q.QEnd+aRecordSize)
	binary.BigEndian.PutUint16(resp[0:2], q.ID)
	flags := uint16(flagQR) | uint16(flagAA) | (uint16(q.Opcode) << 11) | RCodeNoError
	if q.RD {
		flags |= flagRD
	}
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT=1
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	copy(resp[dnsHeaderSize:q.QEnd], pkt[dnsHeaderSize:q.QEnd])

	// Answer RR using compression pointer to offset 12 (0xC00C).
	off := q.QEnd
	resp[off] = 0xC0
	resp[off+1] = dnsHeaderSize
	binary.BigEndian.PutUint16(resp[off+2:off+4], TypeA)
	binary.BigEndian.PutUint16(resp[off+4:off+6], ClassIN)
	binary.BigEndian.PutUint32(resp[off+6:off+10], 60) // TTL 60s
	binary.BigEndian.PutUint16(resp[off+10:off+12], 4) // RDLENGTH 4
	copy(resp[off+12:off+16], syntheticIPv4[:])
	return resp
}

func qtypeName(qt uint16) string {
	switch qt {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qt)
	}
}
