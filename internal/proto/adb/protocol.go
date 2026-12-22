package adb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ADB binary wire protocol command identifiers (little-endian 4-byte ASCII).
const (
	CmdSYNC uint32 = 0x434e5953 // "SYNC"
	CmdCNXN uint32 = 0x4e584e43 // "CNXN"
	CmdAUTH uint32 = 0x48545541 // "AUTH"
	CmdOPEN uint32 = 0x4e45504f // "OPEN"
	CmdOKAY uint32 = 0x59414b4f // "OKAY"
	CmdCLSE uint32 = 0x45534c43 // "CLSE"
	CmdWRTE uint32 = 0x45545257 // "WRTE"

	// HeaderSize is the fixed 24-byte ADB message header length.
	HeaderSize = 24
	// MaxPayloadBytes is the hard upper bound on an ADB packet payload (256 KB).
	MaxPayloadBytes uint32 = 256 * 1024

	// ProtocolVersion is the standard ADB protocol version (0x01000000).
	ProtocolVersion uint32 = 0x01000000
	// DefaultMaxData is the default ADB maxdata chunk size.
	DefaultMaxData uint32 = 4096
)

var (
	// ErrInvalidMagic is returned when header magic != command ^ 0xffffffff.
	ErrInvalidMagic = errors.New("adb: invalid packet magic")
	// ErrPayloadTooLarge is returned when data_length exceeds MaxPayloadBytes.
	ErrPayloadTooLarge = errors.New("adb: payload exceeds maximum size")
)

// Packet represents a single decoded ADB binary protocol frame.
type Packet struct {
	Command    uint32
	Arg0       uint32
	Arg1       uint32
	DataLength uint32
	DataCRC32  uint32
	Magic      uint32
	Data       []byte
}

// ParsePacket reads and validates one binary ADB packet from r.
// It enforces a hard 256 KB payload limit and validates magic == command ^ 0xffffffff.
func ParsePacket(r io.Reader) (Packet, error) {
	if r == nil {
		return Packet{}, errors.New("adb: nil reader")
	}

	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Packet{}, err
	}

	pkt := Packet{
		Command:    binary.LittleEndian.Uint32(hdr[0:4]),
		Arg0:       binary.LittleEndian.Uint32(hdr[4:8]),
		Arg1:       binary.LittleEndian.Uint32(hdr[8:12]),
		DataLength: binary.LittleEndian.Uint32(hdr[12:16]),
		DataCRC32:  binary.LittleEndian.Uint32(hdr[16:20]),
		Magic:      binary.LittleEndian.Uint32(hdr[20:24]),
	}

	if pkt.Magic != (pkt.Command ^ 0xffffffff) {
		return Packet{}, fmt.Errorf("%w: cmd=0x%08x magic=0x%08x", ErrInvalidMagic, pkt.Command, pkt.Magic)
	}
	if pkt.DataLength > MaxPayloadBytes {
		return Packet{}, fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, pkt.DataLength, MaxPayloadBytes)
	}

	if pkt.DataLength > 0 {
		pkt.Data = make([]byte, pkt.DataLength)
		if _, err := io.ReadFull(r, pkt.Data); err != nil {
			return Packet{}, err
		}
	}

	return pkt, nil
}

// WritePacket serializes and writes a binary ADB packet to w, computing
// data_length, data_crc32 (ADB byte-sum checksum), and magic automatically.
func WritePacket(w io.Writer, cmd, arg0, arg1 uint32, data []byte) error {
	if w == nil {
		return errors.New("adb: nil writer")
	}
	if uint64(len(data)) > uint64(MaxPayloadBytes) {
		return fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, len(data), MaxPayloadBytes)
	}

	var hdr [HeaderSize]byte
	binary.LittleEndian.PutUint32(hdr[0:4], cmd)
	binary.LittleEndian.PutUint32(hdr[4:8], arg0)
	binary.LittleEndian.PutUint32(hdr[8:12], arg1)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(data)))
	binary.LittleEndian.PutUint32(hdr[16:20], payloadChecksum(data))
	binary.LittleEndian.PutUint32(hdr[20:24], cmd^0xffffffff)

	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	return nil
}

// payloadChecksum computes the ADB protocol data checksum (32-bit sum of bytes).
func payloadChecksum(data []byte) uint32 {
	var sum uint32
	for _, b := range data {
		sum += uint32(b)
	}
	return sum
}
