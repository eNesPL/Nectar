package ics

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/identity"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

type memSink struct {
	mu     sync.Mutex
	events []telemetry.Event
}

func (s *memSink) Emit(ev telemetry.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *memSink) snapshot() []telemetry.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.Event, len(s.events))
	copy(out, s.events)
	return out
}

func startTestICS(t *testing.T) (*Module, *memSink) {
	t.Helper()
	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), nil)
	sink := &memSink{}
	deps := &app.Deps{
		Cfg: config.Default(),
		Identity: &identity.Identity{
			Persona:  "iot-edge-gateway",
			Hostname: "plc-edge-04",
			BootTime: time.Now().Add(-2 * time.Hour),
		},
		Seeder: seeder,
		Sink:   sink,
		Limits: limits.New(limits.Config{GlobalMaxConn: 64}),
	}
	mod := New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1:0"}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for (mod.ModbusAddr() == "" || mod.SNMPAddr() == "") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if mod.ModbusAddr() == "" || mod.SNMPAddr() == "" {
		cancel()
		t.Fatalf("ics listeners did not bind in time (modbus=%q, snmp=%q)", mod.ModbusAddr(), mod.SNMPAddr())
	}

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("ics Start returned error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("ics Start did not exit after cancel")
		}
	})

	return mod, sink
}

func sendModbusReq(t *testing.T, conn net.Conn, txID uint16, unitID uint8, pdu []byte) ModbusFrame {
	t.Helper()
	adu := encodeModbusADU(txID, unitID, pdu)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(adu); err != nil {
		t.Fatalf("modbus write: %v", err)
	}
	hdr := make([]byte, mbapHeaderSize)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatalf("modbus read hdr: %v", err)
	}
	length := binary.BigEndian.Uint16(hdr[4:6])
	rem := make([]byte, int(length)-1)
	if _, err := io.ReadFull(conn, rem); err != nil {
		t.Fatalf("modbus read pdu: %v", err)
	}
	full := append(hdr, rem...)
	frame, err := ParseModbusFrame(full)
	if err != nil {
		t.Fatalf("ParseModbusFrame response: %v", err)
	}
	return frame
}

func TestModbusTCPFlow(t *testing.T) {
	mod, sink := startTestICS(t)

	conn, err := net.DialTimeout("tcp", mod.ModbusAddr(), time.Second)
	if err != nil {
		t.Fatalf("dial modbus %s: %v", mod.ModbusAddr(), err)
	}
	defer conn.Close()

	// 1. FC 03: Read 4 Holding Registers starting at address 0.
	resp := sendModbusReq(t, conn, 1, 1, []byte{FCReadHoldingRegisters, 0x00, 0x00, 0x00, 0x04})
	if resp.FunctionCode != FCReadHoldingRegisters {
		t.Fatalf("FC03 response code = 0x%02x, want 0x03", resp.FunctionCode)
	}
	if len(resp.Data) != 9 || resp.Data[0] != 8 {
		t.Fatalf("FC03 unexpected data length %d (byteCount=%d)", len(resp.Data), resp.Data[0])
	}

	// Deterministic check: reading the same registers again yields identical values.
	resp2 := sendModbusReq(t, conn, 2, 1, []byte{FCReadHoldingRegisters, 0x00, 0x00, 0x00, 0x04})
	if !bytes.Equal(resp.Data, resp2.Data) {
		t.Fatalf("FC03 not deterministic: %x vs %x", resp.Data, resp2.Data)
	}

	// 2. FC 06: Write Single Register (addr=1, val=0xBEEF) -> must emit intent T0855.
	wResp := sendModbusReq(t, conn, 3, 1, []byte{FCWriteSingleRegister, 0x00, 0x01, 0xBE, 0xEF})
	if wResp.FunctionCode != FCWriteSingleRegister {
		t.Fatalf("FC06 response code = 0x%02x, want 0x06", wResp.FunctionCode)
	}
	if !bytes.Equal(wResp.Data, []byte{0x00, 0x01, 0xBE, 0xEF}) {
		t.Fatalf("FC06 echo mismatch: %x", wResp.Data)
	}

	// Read back register 1 in same session -> should reflect 0xBEEF.
	rAfter := sendModbusReq(t, conn, 4, 1, []byte{FCReadHoldingRegisters, 0x00, 0x01, 0x00, 0x01})
	if len(rAfter.Data) != 3 || binary.BigEndian.Uint16(rAfter.Data[1:3]) != 0xBEEF {
		t.Fatalf("FC03 after FC06 = %x, want 0xBEEF", rAfter.Data)
	}

	// 3. FC 2B: Read Device Identification (MEI 0x0E, Basic 0x01, ObjectID 0x00).
	idResp := sendModbusReq(t, conn, 5, 1, []byte{FCReadDeviceID, meiReadDeviceID, 0x01, 0x00})
	if idResp.FunctionCode != FCReadDeviceID {
		t.Fatalf("FC2B response code = 0x%02x, want 0x2B", idResp.FunctionCode)
	}
	idStr := string(idResp.Data)
	if !strings.Contains(idStr, "Schneider Electric") || !strings.Contains(idStr, "Modicon M340") {
		t.Fatalf("FC2B device ID missing expected strings, got %q", idStr)
	}

	// Verify T0855 intent event from FC 06 write.
	deadline := time.Now().Add(time.Second)
	var foundWrite bool
	for time.Now().Before(deadline) {
		for _, ev := range sink.snapshot() {
			if ev.Type == "intent" &&
				ev.Protocol == "modbus" &&
				ev.Fields["intent"] == "ics_write" &&
				ev.Fields["mitre"] == "T0855" {
				foundWrite = true
				break
			}
		}
		if foundWrite {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !foundWrite {
		t.Fatalf("expected modbus ics_write (T0855) intent event, got: %+v", sink.snapshot())
	}
}

func buildTestSNMPRequest(version int32, community string, pduType byte, reqID int32, oids []string) []byte {
	var vbs []byte
	for _, oid := range oids {
		item := append(encodeOID(oid), encodeTLV(tagNull, nil)...)
		vbs = append(vbs, encodeTLV(tagSequence, item)...)
	}
	var pduContent []byte
	pduContent = append(pduContent, encodeInt32(reqID)...)
	pduContent = append(pduContent, encodeInt32(0)...)
	pduContent = append(pduContent, encodeInt32(0)...)
	pduContent = append(pduContent, encodeTLV(tagSequence, vbs)...)

	var msgContent []byte
	msgContent = append(msgContent, encodeInt32(version)...)
	msgContent = append(msgContent, encodeTLV(tagOctetString, []byte(community))...)
	msgContent = append(msgContent, encodeTLV(pduType, pduContent)...)
	return encodeTLV(tagSequence, msgContent)
}

func sendSNMPUDP(t *testing.T, addr string, pkt []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial snmp udp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("snmp write: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("snmp read: %v", err)
	}
	return buf[:n]
}

func TestSNMPUDPFlow(t *testing.T) {
	mod, sink := startTestICS(t)

	// 1. GetRequest for sysDescr (1.3.6.1.2.1.1.1.0), sysObjectID (1.3.6.1.2.1.1.2.0), sysName (1.3.6.1.2.1.1.5.0).
	getReq := buildTestSNMPRequest(SNMPVersion2c, "public", PDUGetRequest, 1001, []string{
		"1.3.6.1.2.1.1.1.0",
		"1.3.6.1.2.1.1.2.0",
		"1.3.6.1.2.1.1.5.0",
	})
	resp := sendSNMPUDP(t, mod.SNMPAddr(), getReq)

	// Decode outer SEQUENCE -> version -> community -> GetResponse (0xA2).
	tag, body, _, err := readTLV(resp)
	if err != nil || tag != tagSequence {
		t.Fatalf("invalid SNMP GetResponse outer sequence: err=%v tag=0x%02x", err, tag)
	}
	_, _, rest, err := readTLV(body) // version
	if err != nil {
		t.Fatalf("read version: %v", err)
	}
	_, commVal, rest, err := readTLV(rest) // community
	if err != nil || string(commVal) != "public" {
		t.Fatalf("community = %q, err=%v, want public", string(commVal), err)
	}
	pduTag, _, _, err := readTLV(rest)
	if err != nil || pduTag != PDUGetResponse {
		t.Fatalf("PDU tag = 0x%02x, want GetResponse (0xA2)", pduTag)
	}
	if !bytes.Contains(resp, []byte("Schneider Electric Modicon M340")) {
		t.Fatalf("SNMP GetResponse missing sysDescr string")
	}
	if !bytes.Contains(resp, []byte("plc-edge-04")) {
		t.Fatalf("SNMP GetResponse missing sysName (Identity.Hostname)")
	}

	// 2. SetRequest with community "private" -> must emit auth + intent (T0855).
	setReq := buildTestSNMPRequest(SNMPVersion2c, "private", PDUSetRequest, 1002, []string{
		"1.3.6.1.2.1.1.5.0",
	})
	_ = sendSNMPUDP(t, mod.SNMPAddr(), setReq)

	deadline := time.Now().Add(time.Second)
	var foundAuthPublic, foundSetIntent bool
	for time.Now().Before(deadline) {
		for _, ev := range sink.snapshot() {
			if ev.Type == "auth" && ev.Protocol == "snmp" && ev.Fields["community"] == "public" {
				foundAuthPublic = true
			}
			if ev.Type == "intent" && ev.Protocol == "snmp" && ev.Fields["mitre"] == "T0855" {
				foundSetIntent = true
			}
		}
		if foundAuthPublic && foundSetIntent {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !foundAuthPublic {
		t.Fatalf("expected snmp auth event with community=public, got: %+v", sink.snapshot())
	}
	if !foundSetIntent {
		t.Fatalf("expected snmp SetRequest intent (T0855), got: %+v", sink.snapshot())
	}
}

func FuzzParseModbusFrame(f *testing.F) {
	f.Add(encodeModbusADU(1, 1, []byte{FCReadHoldingRegisters, 0, 0, 0, 4}))
	f.Add(encodeModbusADU(2, 1, []byte{FCWriteSingleRegister, 0, 1, 0x12, 0x34}))
	f.Add(encodeModbusADU(3, 1, []byte{FCReadDeviceID, meiReadDeviceID, 1, 0}))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := ParseModbusFrame(data)
		if err != nil {
			return
		}
		if len(data) > MaxModbusFrameBytes {
			t.Fatalf("accepted Modbus frame > %d bytes", MaxModbusFrameBytes)
		}
		plc := newPLCState(nil)
		_ = plc.handleFrame(frame)
	})
}

func FuzzParseSNMPMessage(f *testing.F) {
	f.Add(buildTestSNMPRequest(SNMPVersion2c, "public", PDUGetRequest, 1, []string{"1.3.6.1.2.1.1.1.0"}))
	f.Add(buildTestSNMPRequest(SNMPVersion1, "private", PDUSetRequest, 2, []string{"1.3.6.1.2.1.1.5.0"}))
	f.Add([]byte{0x30, 0x80})       // indefinite length
	f.Add([]byte{0x30, 0x84, 0xFF}) // truncated long length
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := ParseSNMPMessage(data)
		if err != nil {
			return
		}
		if len(data) > MaxSNMPPacketBytes {
			t.Fatalf("accepted SNMP message > %d bytes", MaxSNMPPacketBytes)
		}
		_ = buildSNMPGetResponse(msg, nil)
	})
}
