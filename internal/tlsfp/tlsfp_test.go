package tlsfp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type chSpec struct {
	legacyVer   uint16
	ciphers     []uint16
	sni         string
	alpn        []string
	supportedV  []uint16
	sigAlgs     []uint16
	extraExts   []extSpec
	rawOnly     bool
	splitRecord int // if > 0, split handshake across records of this size
}

type extSpec struct {
	typ  uint16
	data []byte
}

func buildClientHello(spec chSpec) []byte {
	var body bytes.Buffer
	// Legacy version
	_ = binary.Write(&body, binary.BigEndian, spec.legacyVer)
	// Random (32 bytes)
	body.Write(bytes.Repeat([]byte{0xab}, 32))
	// Session ID (empty)
	body.WriteByte(0)
	// Ciphers
	_ = binary.Write(&body, binary.BigEndian, uint16(len(spec.ciphers)*2))
	for _, c := range spec.ciphers {
		_ = binary.Write(&body, binary.BigEndian, c)
	}
	// Compression methods (null)
	body.WriteByte(1)
	body.WriteByte(0)

	var exts bytes.Buffer
	writeExt := func(typ uint16, data []byte) {
		_ = binary.Write(&exts, binary.BigEndian, typ)
		_ = binary.Write(&exts, binary.BigEndian, uint16(len(data)))
		exts.Write(data)
	}

	if spec.sni != "" {
		var sniData bytes.Buffer
		_ = binary.Write(&sniData, binary.BigEndian, uint16(1+2+len(spec.sni)))
		sniData.WriteByte(0) // host_name
		_ = binary.Write(&sniData, binary.BigEndian, uint16(len(spec.sni)))
		sniData.WriteString(spec.sni)
		writeExt(extServerName, sniData.Bytes())
	}

	if len(spec.alpn) > 0 {
		var list bytes.Buffer
		for _, p := range spec.alpn {
			list.WriteByte(byte(len(p)))
			list.WriteString(p)
		}
		var alpnData bytes.Buffer
		_ = binary.Write(&alpnData, binary.BigEndian, uint16(list.Len()))
		alpnData.Write(list.Bytes())
		writeExt(extALPN, alpnData.Bytes())
	}

	if len(spec.supportedV) > 0 {
		var sv bytes.Buffer
		sv.WriteByte(byte(len(spec.supportedV) * 2))
		for _, v := range spec.supportedV {
			_ = binary.Write(&sv, binary.BigEndian, v)
		}
		writeExt(extSupportedVersions, sv.Bytes())
	}

	if len(spec.sigAlgs) > 0 {
		var sa bytes.Buffer
		_ = binary.Write(&sa, binary.BigEndian, uint16(len(spec.sigAlgs)*2))
		for _, a := range spec.sigAlgs {
			_ = binary.Write(&sa, binary.BigEndian, a)
		}
		writeExt(extSignatureAlgorithms, sa.Bytes())
	}

	for _, e := range spec.extraExts {
		writeExt(e.typ, e.data)
	}

	if exts.Len() > 0 {
		_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
		body.Write(exts.Bytes())
	}

	var hs bytes.Buffer
	hs.WriteByte(tlsHandshakeClientHello)
	l := body.Len()
	hs.WriteByte(byte(l >> 16))
	hs.WriteByte(byte(l >> 8))
	hs.WriteByte(byte(l))
	hs.Write(body.Bytes())

	if spec.rawOnly {
		return hs.Bytes()
	}

	raw := hs.Bytes()
	if spec.splitRecord <= 0 {
		var rec bytes.Buffer
		rec.WriteByte(tlsContentTypeHandshake)
		rec.WriteByte(0x03)
		rec.WriteByte(0x01)
		_ = binary.Write(&rec, binary.BigEndian, uint16(len(raw)))
		rec.Write(raw)
		return rec.Bytes()
	}

	var recs bytes.Buffer
	for i := 0; i < len(raw); i += spec.splitRecord {
		end := i + spec.splitRecord
		if end > len(raw) {
			end = len(raw)
		}
		frag := raw[i:end]
		recs.WriteByte(tlsContentTypeHandshake)
		recs.WriteByte(0x03)
		recs.WriteByte(0x01)
		_ = binary.Write(&recs, binary.BigEndian, uint16(len(frag)))
		recs.Write(frag)
	}
	return recs.Bytes()
}

func sha12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func TestParseClientHelloTLS13WithGREASE(t *testing.T) {
	rec := buildClientHello(chSpec{
		legacyVer:  0x0303,
		ciphers:    []uint16{0x0a0a, 0x1302, 0x1301, 0xc02f, 0xaaaa},
		sni:        "example.com",
		alpn:       []string{"h2", "http/1.1"},
		supportedV: []uint16{0x2a2a, 0x0304, 0x0303},
		sigAlgs:    []uint16{0x0403, 0x0804, 0x0401}, // original order preserved
		extraExts: []extSpec{
			{typ: 0x3a3a, data: nil},       // GREASE ignored
			{typ: 0x0017, data: nil},       // extended_master_secret
			{typ: 0x000a, data: []byte{0}}, // supported_groups
		},
	})

	got, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}

	// Non-GREASE ciphers sorted: 1301,1302,c02f (3)
	// Non-GREASE exts count: sni(0000), alpn(0010), sv(002b), sa(000d), ems(0017), sg(000a) => 6
	// Hash exts (excluding 0000, 0010), sorted: 000a,000d,0017,002b
	// SigAlgs (original order): 0403,0804,0401
	wantA := "t13d0306h2"
	wantB := sha12("1301,1302,c02f")
	wantC := sha12("000a,000d,0017,002b_0403,0804,0401")
	want := wantA + "_" + wantB + "_" + wantC

	if got != want {
		t.Fatalf("JA4 mismatch:\n got: %s\nwant: %s", got, want)
	}

	// Determinism check and raw handshake equivalence.
	raw := buildClientHello(chSpec{
		legacyVer:  0x0303,
		ciphers:    []uint16{0x1301, 0xc02f, 0x1302}, // reordered -> same b
		sni:        "example.com",
		alpn:       []string{"h2", "http/1.1"},
		supportedV: []uint16{0x0304, 0x0303},
		sigAlgs:    []uint16{0x0403, 0x0804, 0x0401},
		extraExts: []extSpec{
			{typ: 0x000a, data: []byte{0}},
			{typ: 0x0017, data: nil},
		},
		rawOnly: true,
	})
	gotRaw, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("ParseClientHello(raw) failed: %v", err)
	}
	if gotRaw != want {
		t.Fatalf("raw/reordered JA4 mismatch: got %s want %s", gotRaw, want)
	}
}

func TestParseClientHelloTLS12NoSNIAndIPSni(t *testing.T) {
	recNoSNI := buildClientHello(chSpec{
		legacyVer: 0x0303,
		ciphers:   []uint16{0xc02f, 0xc030},
		extraExts: []extSpec{{typ: 0x0017, data: nil}},
	})
	got, err := ParseClientHello(recNoSNI)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "t12i020100_" + sha12("c02f,c030") + "_" + sha12("0017")
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}

	// IP literal SNI should yield "i".
	recIPSni := buildClientHello(chSpec{
		legacyVer: 0x0303,
		ciphers:   []uint16{0xc02f},
		sni:       "192.0.2.1",
		alpn:      []string{"http/1.1"},
	})
	gotIP, err := ParseClientHello(recIPSni)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(gotIP, "t12i0102h1_") {
		t.Fatalf("expected IP SNI prefix t12i0102h1_, got %s", gotIP)
	}
}

func TestParseClientHelloFragmented(t *testing.T) {
	rec := buildClientHello(chSpec{
		legacyVer:   0x0303,
		ciphers:     []uint16{0x1301, 0x1302},
		sni:         "frag.example.test",
		alpn:        []string{"h2"},
		supportedV:  []uint16{0x0304},
		sigAlgs:     []uint16{0x0403, 0x0804},
		splitRecord: 32,
	})
	single := buildClientHello(chSpec{
		legacyVer:  0x0303,
		ciphers:    []uint16{0x1301, 0x1302},
		sni:        "frag.example.test",
		alpn:       []string{"h2"},
		supportedV: []uint16{0x0304},
		sigAlgs:    []uint16{0x0403, 0x0804},
	})
	a, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("fragmented parse failed: %v", err)
	}
	b, err := ParseClientHello(single)
	if err != nil {
		t.Fatalf("single parse failed: %v", err)
	}
	if a != b {
		t.Fatalf("fragmented %s != single %s", a, b)
	}
}

func TestParseClientHelloMalformedNoPanic(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		{0x16},
		{0x16, 0x03, 0x01, 0x00, 0x10},
		{0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00},
		{0x01, 0x00, 0x00, 0x20, 0x03, 0x03},
		{0x17, 0x03, 0x03, 0x00, 0x05, 0, 1, 2, 3, 4},
	}
	for i, data := range cases {
		if _, err := ParseClientHello(data); err == nil {
			t.Errorf("case %d: expected error for malformed input", i)
		}
	}
}

func TestJA4H(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.test/path", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.ProtoMajor, req.ProtoMinor = 1, 1
	req.Header.Set("User-Agent", "test-agent/1.0")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Referer", "https://ref.example/")
	req.AddCookie(&http.Cookie{Name: "b_tok", Value: "2"})
	req.AddCookie(&http.Cookie{Name: "a_sid", Value: "1"})

	got := JA4H(req)
	want := "ge11cr03enus_" + sha12("accept,accept-language,user-agent") + "_" + sha12("a_sid,b_tok")
	if got != want {
		t.Fatalf("JA4H mismatch:\n got: %s\nwant: %s", got, want)
	}

	// Request without cookies, referer, accept-language.
	req2, _ := http.NewRequest(http.MethodPost, "https://example.test/", nil)
	req2.ProtoMajor, req2.ProtoMinor = 2, 0
	got2 := JA4H(req2)
	want2 := "po20nn000000_" + emptyHash12 + "_" + emptyHash12
	if got2 != want2 {
		t.Fatalf("JA4H minimal mismatch: got %s want %s", got2, want2)
	}

	// Nil request safety.
	if gotNil := JA4H(nil); gotNil == "" {
		t.Fatal("JA4H(nil) returned empty string")
	}
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nectar.test"},
		DNSNames:     []string{"nectar.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func TestWrapListenerWithTLSHandshake(t *testing.T) {
	rawLN, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrappedLN := WrapListener(rawLN)
	defer wrappedLN.Close()

	cert := selfSignedCert(t)
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	type result struct {
		ja4     string
		ctxJA4  string
		payload string
		err     error
	}
	resCh := make(chan result, 1)

	go func() {
		conn, err := wrappedLN.Accept()
		if err != nil {
			resCh <- result{err: err}
			return
		}
		defer conn.Close()
		tlsConn := tls.Server(conn, srvCfg)
		defer tlsConn.Close()
		if err := tlsConn.Handshake(); err != nil {
			resCh <- result{err: err}
			return
		}
		buf := make([]byte, 32)
		n, err := tlsConn.Read(buf)
		if err != nil {
			resCh <- result{err: err}
			return
		}
		ctx := ConnContext(context.Background(), tlsConn)
		resCh <- result{
			ja4:     FromConn(tlsConn),
			ctxJA4:  FromContext(ctx),
			payload: string(buf[:n]),
		}
	}()

	clientConn, err := tls.Dial("tcp", wrappedLN.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "nectar.test",
		NextProtos:         []string{"h2"},
	})
	if err != nil {
		t.Fatalf("tls.Dial failed: %v", err)
	}
	if _, err := clientConn.Write([]byte("hello nectar")); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	_ = clientConn.Close()

	res := <-resCh
	if res.err != nil {
		t.Fatalf("server error: %v", res.err)
	}
	if res.payload != "hello nectar" {
		t.Fatalf("payload mismatch: %q", res.payload)
	}
	parts := strings.Split(res.ja4, "_")
	if len(parts) != 3 {
		t.Fatalf("invalid JA4 format: %q", res.ja4)
	}
	if !strings.HasPrefix(parts[0], "t13d") || !strings.HasSuffix(parts[0], "h2") {
		t.Fatalf("unexpected JA4 part a: %q (full: %q)", parts[0], res.ja4)
	}
	if len(parts[1]) != 12 || len(parts[2]) != 12 {
		t.Fatalf("unexpected JA4 hash lengths: %q", res.ja4)
	}
	if res.ctxJA4 != res.ja4 {
		t.Fatalf("context JA4 %q != conn JA4 %q", res.ctxJA4, res.ja4)
	}
}

func TestWrapListenerNonTLSPassthrough(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	pc := &peekConn{Conn: c1, peekTimeout: 200 * time.Millisecond}
	go func() {
		_, _ = c2.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	}()

	buf := make([]byte, 64)
	n, err := pc.Read(buf)
	if err != nil {
		t.Fatalf("first read error: %v", err)
	}
	got := string(buf[:n])
	// Drain any remaining bytes.
	if len(got) < len("GET / HTTP/1.1\r\n\r\n") {
		n2, err2 := pc.Read(buf)
		if err2 != nil {
			t.Fatalf("second read error: %v", err2)
		}
		got += string(buf[:n2])
	}
	if got != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("non-TLS data corrupted: %q", got)
	}
	if ja4 := FromConn(pc); ja4 != "" {
		t.Fatalf("expected empty JA4 for non-TLS, got %q", ja4)
	}
}

func FuzzParseClientHello(f *testing.F) {
	f.Add(buildClientHello(chSpec{
		legacyVer:  0x0303,
		ciphers:    []uint16{0x0a0a, 0x1301, 0x1302},
		sni:        "fuzz.test",
		alpn:       []string{"h2"},
		supportedV: []uint16{0x0304},
		sigAlgs:    []uint16{0x0403, 0x0804},
	}))
	f.Add(buildClientHello(chSpec{
		legacyVer: 0x0303,
		ciphers:   []uint16{0xc02f},
		rawOnly:   true,
	}))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x01})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		ja4, err := ParseClientHello(data)
		if err != nil {
			return
		}
		parts := strings.Split(ja4, "_")
		if len(parts) != 3 {
			t.Fatalf("invalid JA4 produced for input len=%d: %q", len(data), ja4)
		}
	})
}
