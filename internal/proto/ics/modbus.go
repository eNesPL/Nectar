package ics

import (
	"encoding/binary"
	"errors"

	"github.com/nectar-honeypot/nectar/internal/core"
)

const (
	// MaxModbusFrameBytes is the maximum Modbus TCP ADU size (7-byte MBAP + 253-byte PDU = 260 B).
	MaxModbusFrameBytes = 260
	mbapHeaderSize      = 7

	// Modbus Function Codes.
	FCReadCoils              uint8 = 0x01
	FCReadDiscreteInputs     uint8 = 0x02
	FCReadHoldingRegisters   uint8 = 0x03
	FCReadInputRegisters     uint8 = 0x04
	FCWriteSingleCoil        uint8 = 0x05
	FCWriteSingleRegister    uint8 = 0x06
	FCWriteMultipleCoils     uint8 = 0x0F
	FCWriteMultipleRegisters uint8 = 0x10
	FCReadDeviceID           uint8 = 0x2B

	// Modbus Exception Codes.
	ExIllegalFunction  uint8 = 0x01
	ExIllegalDataAddr  uint8 = 0x02
	ExIllegalDataValue uint8 = 0x03

	meiReadDeviceID uint8 = 0x0E
)

var (
	ErrModbusTooShort = errors.New("modbus: frame shorter than 8 bytes")
	ErrModbusTooLarge = errors.New("modbus: frame exceeds 260 bytes")
	ErrModbusProtoID  = errors.New("modbus: non-zero protocol identifier")
	ErrModbusLength   = errors.New("modbus: invalid MBAP length")
)

// ModbusFrame represents a parsed Modbus TCP ADU (7-byte MBAP header + PDU).
type ModbusFrame struct {
	TransactionID uint16
	ProtocolID    uint16
	Length        uint16
	UnitID        uint8
	FunctionCode  uint8
	Data          []byte
}

// ParseModbusFrame parses a single Modbus TCP frame (MBAP header + PDU, max 260 bytes).
func ParseModbusFrame(data []byte) (ModbusFrame, error) {
	if len(data) < mbapHeaderSize+1 {
		return ModbusFrame{}, ErrModbusTooShort
	}
	if len(data) > MaxModbusFrameBytes {
		return ModbusFrame{}, ErrModbusTooLarge
	}

	txID := binary.BigEndian.Uint16(data[0:2])
	protoID := binary.BigEndian.Uint16(data[2:4])
	if protoID != 0 {
		return ModbusFrame{}, ErrModbusProtoID
	}
	length := binary.BigEndian.Uint16(data[4:6])
	if length < 2 {
		return ModbusFrame{}, ErrModbusLength
	}
	totalLen := 6 + int(length)
	if totalLen > MaxModbusFrameBytes {
		return ModbusFrame{}, ErrModbusTooLarge
	}
	if totalLen > len(data) {
		return ModbusFrame{}, ErrModbusLength
	}

	unitID := data[6]
	fc := data[7]
	pduData := make([]byte, totalLen-8)
	copy(pduData, data[8:totalLen])

	return ModbusFrame{
		TransactionID: txID,
		ProtocolID:    protoID,
		Length:        length,
		UnitID:        unitID,
		FunctionCode:  fc,
		Data:          pduData,
	}, nil
}

// isModbusWriteFC reports whether fc is a write/control function code (FC 05/06/15/16).
func isModbusWriteFC(fc uint8) bool {
	switch fc {
	case FCWriteSingleCoil, FCWriteSingleRegister, FCWriteMultipleCoils, FCWriteMultipleRegisters:
		return true
	default:
		return false
	}
}

func modbusFCName(fc uint8) string {
	switch fc {
	case FCReadCoils:
		return "read_coils"
	case FCReadDiscreteInputs:
		return "read_discrete_inputs"
	case FCReadHoldingRegisters:
		return "read_holding_registers"
	case FCReadInputRegisters:
		return "read_input_registers"
	case FCWriteSingleCoil:
		return "write_single_coil"
	case FCWriteSingleRegister:
		return "write_single_register"
	case FCWriteMultipleCoils:
		return "write_multiple_coils"
	case FCWriteMultipleRegisters:
		return "write_multiple_registers"
	case FCReadDeviceID:
		return "read_device_identification"
	default:
		return "unknown"
	}
}

// plcState holds per-connection overlay registers and coils backed by deterministic base values.
type plcState struct {
	seeder *core.Seeder
	regs   map[uint16]uint16
	coils  map[uint16]bool
}

func newPLCState(seeder *core.Seeder) *plcState {
	return &plcState{
		seeder: seeder,
		regs:   make(map[uint16]uint16),
		coils:  make(map[uint16]bool),
	}
}

// holdingRegister returns a deterministic PLC holding register value for addr.
func (p *plcState) holdingRegister(addr uint16) uint16 {
	if v, ok := p.regs[addr]; ok {
		return v
	}
	if p.seeder != nil {
		b := p.seeder.Seed("ics-modbus-hr", string([]byte{byte(addr >> 8), byte(addr)}))
		return binary.BigEndian.Uint16(b[:2])
	}
	// Deterministic fallback PLC register profile (setpoints, PID gains, status words).
	return 0x1000 + addr*17
}

// inputRegister returns a deterministic PLC input register (sensor telemetry).
func (p *plcState) inputRegister(addr uint16) uint16 {
	if p.seeder != nil {
		b := p.seeder.Seed("ics-modbus-ir", string([]byte{byte(addr >> 8), byte(addr)}))
		return binary.BigEndian.Uint16(b[:2]) % 4096
	}
	return 2000 + (addr*13)%1000
}

func (p *plcState) coil(addr uint16) bool {
	if v, ok := p.coils[addr]; ok {
		return v
	}
	return (addr % 3) == 0
}

func (p *plcState) discreteInput(addr uint16) bool {
	return (addr % 2) == 0
}

// buildModbusResponse processes a parsed ModbusFrame against plcState and returns the wire ADU.
func (p *plcState) handleFrame(req ModbusFrame) []byte {
	switch req.FunctionCode {
	case FCReadCoils:
		if len(req.Data) != 4 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(req.Data[0:2])
		qty := binary.BigEndian.Uint16(req.Data[2:4])
		if qty < 1 || qty > 2000 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		byteCount := (int(qty) + 7) / 8
		pdu := make([]byte, 2+byteCount)
		pdu[0] = FCReadCoils
		pdu[1] = byte(byteCount)
		for i := 0; i < int(qty); i++ {
			if p.coil(start + uint16(i)) {
				pdu[2+i/8] |= 1 << uint(i%8)
			}
		}
		return encodeModbusADU(req.TransactionID, req.UnitID, pdu)

	case FCReadDiscreteInputs:
		if len(req.Data) != 4 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(req.Data[0:2])
		qty := binary.BigEndian.Uint16(req.Data[2:4])
		if qty < 1 || qty > 2000 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		byteCount := (int(qty) + 7) / 8
		pdu := make([]byte, 2+byteCount)
		pdu[0] = FCReadDiscreteInputs
		pdu[1] = byte(byteCount)
		for i := 0; i < int(qty); i++ {
			if p.discreteInput(start + uint16(i)) {
				pdu[2+i/8] |= 1 << uint(i%8)
			}
		}
		return encodeModbusADU(req.TransactionID, req.UnitID, pdu)

	case FCReadHoldingRegisters:
		if len(req.Data) != 4 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(req.Data[0:2])
		qty := binary.BigEndian.Uint16(req.Data[2:4])
		if qty < 1 || qty > 125 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		pdu := make([]byte, 2+int(qty)*2)
		pdu[0] = FCReadHoldingRegisters
		pdu[1] = byte(qty * 2)
		for i := 0; i < int(qty); i++ {
			val := p.holdingRegister(start + uint16(i))
			binary.BigEndian.PutUint16(pdu[2+i*2:4+i*2], val)
		}
		return encodeModbusADU(req.TransactionID, req.UnitID, pdu)

	case FCReadInputRegisters:
		if len(req.Data) != 4 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(req.Data[0:2])
		qty := binary.BigEndian.Uint16(req.Data[2:4])
		if qty < 1 || qty > 125 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		pdu := make([]byte, 2+int(qty)*2)
		pdu[0] = FCReadInputRegisters
		pdu[1] = byte(qty * 2)
		for i := 0; i < int(qty); i++ {
			val := p.inputRegister(start + uint16(i))
			binary.BigEndian.PutUint16(pdu[2+i*2:4+i*2], val)
		}
		return encodeModbusADU(req.TransactionID, req.UnitID, pdu)

	case FCWriteSingleCoil:
		if len(req.Data) != 4 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(req.Data[0:2])
		val := binary.BigEndian.Uint16(req.Data[2:4])
		if val != 0x0000 && val != 0xFF00 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		if len(p.coils) < 256 {
			p.coils[addr] = val == 0xFF00
		}
		pdu := append([]byte{FCWriteSingleCoil}, req.Data...)
		return encodeModbusADU(req.TransactionID, req.UnitID, pdu)

	case FCWriteSingleRegister:
		if len(req.Data) != 4 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(req.Data[0:2])
		val := binary.BigEndian.Uint16(req.Data[2:4])
		if len(p.regs) < 256 {
			p.regs[addr] = val
		}
		pdu := append([]byte{FCWriteSingleRegister}, req.Data...)
		return encodeModbusADU(req.TransactionID, req.UnitID, pdu)

	case FCWriteMultipleCoils:
		if len(req.Data) < 5 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(req.Data[0:2])
		qty := binary.BigEndian.Uint16(req.Data[2:4])
		bc := int(req.Data[4])
		if qty < 1 || qty > 1968 || bc != (int(qty)+7)/8 || len(req.Data) < 5+bc {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		for i := 0; i < int(qty) && len(p.coils) < 256; i++ {
			p.coils[start+uint16(i)] = (req.Data[5+i/8] & (1 << uint(i%8))) != 0
		}
		pdu := make([]byte, 5)
		pdu[0] = FCWriteMultipleCoils
		binary.BigEndian.PutUint16(pdu[1:3], start)
		binary.BigEndian.PutUint16(pdu[3:5], qty)
		return encodeModbusADU(req.TransactionID, req.UnitID, pdu)

	case FCWriteMultipleRegisters:
		if len(req.Data) < 5 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(req.Data[0:2])
		qty := binary.BigEndian.Uint16(req.Data[2:4])
		bc := int(req.Data[4])
		if qty < 1 || qty > 123 || bc != int(qty)*2 || len(req.Data) < 5+bc {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		for i := 0; i < int(qty) && len(p.regs) < 256; i++ {
			p.regs[start+uint16(i)] = binary.BigEndian.Uint16(req.Data[5+i*2 : 7+i*2])
		}
		pdu := make([]byte, 5)
		pdu[0] = FCWriteMultipleRegisters
		binary.BigEndian.PutUint16(pdu[1:3], start)
		binary.BigEndian.PutUint16(pdu[3:5], qty)
		return encodeModbusADU(req.TransactionID, req.UnitID, pdu)

	case FCReadDeviceID:
		if len(req.Data) < 3 || req.Data[0] != meiReadDeviceID {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		readDevIDCode := req.Data[1]
		if readDevIDCode < 1 || readDevIDCode > 4 {
			return encodeModbusException(req, ExIllegalDataValue)
		}
		objects := []struct {
			id  byte
			val string
		}{
			{0x00, "Schneider Electric"},
			{0x01, "Modicon M340"},
			{0x02, "v3.20"},
		}
		pdu := []byte{
			FCReadDeviceID,
			meiReadDeviceID,
			readDevIDCode,
			0x02, // Conformity Level: regular identification (stream access)
			0x00, // More Follows: no
			0x00, // Next Object ID
			byte(len(objects)),
		}
		for _, obj := range objects {
			pdu = append(pdu, obj.id, byte(len(obj.val)))
			pdu = append(pdu, []byte(obj.val)...)
		}
		return encodeModbusADU(req.TransactionID, req.UnitID, pdu)

	default:
		return encodeModbusException(req, ExIllegalFunction)
	}
}

func encodeModbusADU(txID uint16, unitID uint8, pdu []byte) []byte {
	adu := make([]byte, mbapHeaderSize+len(pdu))
	binary.BigEndian.PutUint16(adu[0:2], txID)
	binary.BigEndian.PutUint16(adu[2:4], 0) // Protocol ID = 0
	binary.BigEndian.PutUint16(adu[4:6], uint16(1+len(pdu)))
	adu[6] = unitID
	copy(adu[7:], pdu)
	return adu
}

func encodeModbusException(req ModbusFrame, exCode uint8) []byte {
	return encodeModbusADU(req.TransactionID, req.UnitID, []byte{req.FunctionCode | 0x80, exCode})
}
