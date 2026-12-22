package telnet

import (
	"bufio"
	"io"
)

// Telnet protocol command bytes (RFC 854).
const (
	iacByte  byte = 0xFF // Interpret As Command
	cmdSE    byte = 0xF0 // End of subnegotiation parameters
	cmdNOP   byte = 0xF1 // No operation
	cmdDM    byte = 0xF2 // Data Mark
	cmdBRK   byte = 0xF3 // Break
	cmdIP    byte = 0xF4 // Interrupt Process
	cmdAO    byte = 0xF5 // Abort Output
	cmdAYT   byte = 0xF6 // Are You There
	cmdEC    byte = 0xF7 // Erase Character
	cmdEL    byte = 0xF8 // Erase Line
	cmdGA    byte = 0xF9 // Go Ahead
	cmdSB    byte = 0xFA // Subnegotiation Begin
	cmdWILL  byte = 0xFB // Option negotiation WILL
	cmdWONT  byte = 0xFC // Option negotiation WONT
	cmdDO    byte = 0xFD // Option negotiation DO
	cmdDONT  byte = 0xFE // Option negotiation DONT
	optEcho  byte = 0x01 // Echo
	optSGA   byte = 0x03 // Suppress Go Ahead
)

const (
	iacStateData uint8 = iota
	iacStateIAC
	iacStateOpt
	iacStateSB
	iacStateSBIAC
)

const (
	maxLineLen = 8192
	maxSBLen   = 4096
)

// iacReader wraps a buffered stream and filters out Telnet IAC negotiation
// sequences (3-byte WILL/WONT/DO/DONT, 2-byte commands, and SB..SE subnegotiations)
// without unbounded buffering.
type iacReader struct {
	br       *bufio.Reader
	state    uint8
	sbBytes  int
	skipCRNL bool
}

func newIACReader(r io.Reader) *iacReader {
	return &iacReader{
		br: bufio.NewReaderSize(r, 1024),
	}
}

// ReadByte returns the next non-IAC payload byte from the stream.
func (r *iacReader) ReadByte() (byte, error) {
	for {
		b, err := r.br.ReadByte()
		if err != nil {
			return 0, err
		}

		switch r.state {
		case iacStateData:
			if b == iacByte {
				r.state = iacStateIAC
				continue
			}
			return b, nil

		case iacStateIAC:
			switch b {
			case iacByte:
				// Escaped literal 0xFF.
				r.state = iacStateData
				return iacByte, nil
			case cmdWILL, cmdWONT, cmdDO, cmdDONT:
				r.state = iacStateOpt
			case cmdSB:
				r.state = iacStateSB
				r.sbBytes = 0
			default:
				// 2-byte Telnet command (NOP, BRK, IP, AYT, GA, etc.).
				r.state = iacStateData
			}

		case iacStateOpt:
			// Option byte of WILL/WONT/DO/DONT; discard and return to data.
			r.state = iacStateData

		case iacStateSB:
			r.sbBytes++
			if b == iacByte {
				r.state = iacStateSBIAC
			} else if r.sbBytes > maxSBLen {
				// Guard against hostile unterminated subnegotiation.
				r.state = iacStateData
			}

		case iacStateSBIAC:
			if b == cmdSE {
				r.state = iacStateData
			} else if b == iacByte {
				// Escaped 0xFF inside subnegotiation.
				r.state = iacStateSB
			} else {
				// Malformed sequence inside SB; resume scanning for SE unless capped.
				if r.sbBytes > maxSBLen {
					r.state = iacStateData
				} else {
					r.state = iacStateSB
				}
			}
		}
	}
}

// readLine reads a single CR/LF-terminated line with IAC filtering, NUL stripping,
// and basic backspace handling. Returns (line, eofWithNoData, err).
// If ctrlC is true, the caller should abort the current line and re-prompt.
func (r *iacReader) readLine() (line string, ctrlC bool, err error) {
	buf := make([]byte, 0, 128)
	for {
		b, readErr := r.ReadByte()
		if readErr != nil {
			if len(buf) > 0 && readErr == io.EOF {
				return string(buf), false, nil
			}
			return string(buf), false, readErr
		}

		if r.skipCRNL {
			r.skipCRNL = false
			if b == '\n' || b == 0x00 {
				continue
			}
		}

		switch b {
		case '\r':
			r.skipCRNL = true
			return string(buf), false, nil
		case '\n':
			return string(buf), false, nil
		case 0x00:
			// Telnet NVT NUL padding.
			continue
		case 0x03: // Ctrl-C
			return "", true, nil
		case 0x04: // Ctrl-D
			if len(buf) == 0 {
				return "", false, io.EOF
			}
		case 0x08, 0x7f: // Backspace / DEL
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
			}
		default:
			if (b >= 0x20 && b < 0x7f) || b == '\t' {
				if len(buf) < maxLineLen {
					buf = append(buf, b)
				}
			}
		}
	}
}
