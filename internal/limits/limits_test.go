package limits

import (
	"net"
	"sync"
	"testing"
	"time"
)

func TestLimiterPerIPAndIdempotentRelease(t *testing.T) {
	lim := New(Config{MaxConnPerIP: 2})
	ip := net.ParseIP("198.51.100.10")

	r1, ok := lim.Acquire(ip, false)
	if !ok {
		t.Fatal("first acquire should succeed")
	}
	r2, ok := lim.Acquire(ip, false)
	if !ok {
		t.Fatal("second acquire should succeed")
	}
	if _, ok := lim.Acquire(ip, false); ok {
		t.Fatal("third acquire from same IP should be rejected")
	}

	// Releasing r1 multiple times must only free one slot.
	r1()
	r1()
	r1()

	r3, ok := lim.Acquire(ip, false)
	if !ok {
		t.Fatal("acquire after release should succeed")
	}
	if _, ok := lim.Acquire(ip, false); ok {
		t.Fatal("fourth acquire should fail: duplicate release must not free extra slots")
	}

	// IPv4-mapped IPv6 must share the same IP bucket.
	mapped := net.ParseIP("::ffff:198.51.100.10")
	if _, ok := lim.Acquire(mapped, false); ok {
		t.Fatal("IPv4-mapped IPv6 should hit same IP limit")
	}

	r2()
	r3()

	lim.mu.Lock()
	defer lim.mu.Unlock()
	if lim.global != 0 || len(lim.perIP) != 0 || len(lim.perSubnet) != 0 {
		t.Fatalf("expected clean maps after release: global=%d perIP=%d perSubnet=%d",
			lim.global, len(lim.perIP), len(lim.perSubnet))
	}
}

func TestLimiterSubnet24And64(t *testing.T) {
	lim := New(Config{MaxConnPerSubnet24: 2})

	r1, ok := lim.Acquire(net.ParseIP("203.0.113.1"), false)
	if !ok {
		t.Fatal("expected acquire 1 to succeed")
	}
	r2, ok := lim.Acquire(net.ParseIP("203.0.113.200"), false)
	if !ok {
		t.Fatal("expected acquire 2 to succeed")
	}
	if _, ok := lim.Acquire(net.ParseIP("203.0.113.254"), false); ok {
		t.Fatal("expected third IP in same /24 to be rejected")
	}
	// Different /24 should succeed.
	r3, ok := lim.Acquire(net.ParseIP("203.0.114.1"), false)
	if !ok {
		t.Fatal("expected different /24 to succeed")
	}

	// IPv6 /64 grouping.
	v6a, ok := lim.Acquire(net.ParseIP("2001:db8:1:2::1"), false)
	if !ok {
		t.Fatal("expected v6 acquire 1 to succeed")
	}
	v6b, ok := lim.Acquire(net.ParseIP("2001:db8:1:2::ffff"), false)
	if !ok {
		t.Fatal("expected v6 acquire 2 to succeed")
	}
	if _, ok := lim.Acquire(net.ParseIP("2001:db8:1:2:1234::1"), false); ok {
		t.Fatal("expected third v6 address in same /64 to be rejected")
	}

	r1()
	r2()
	r3()
	v6a()
	v6b()
}

func TestLimiterGlobalAndLongStreams(t *testing.T) {
	lim := New(Config{
		GlobalMaxConn:  3,
		MaxLongStreams: 1,
	})

	r1, ok := lim.Acquire(net.ParseIP("192.0.2.1"), true)
	if !ok {
		t.Fatal("long stream 1 should succeed")
	}
	if _, ok := lim.Acquire(net.ParseIP("192.0.2.2"), true); ok {
		t.Fatal("long stream 2 should be rejected by MaxLongStreams")
	}
	r2, ok := lim.Acquire(net.ParseIP("192.0.2.2"), false)
	if !ok {
		t.Fatal("normal stream 1 should succeed")
	}
	r3, ok := lim.Acquire(net.ParseIP("192.0.2.3"), false)
	if !ok {
		t.Fatal("normal stream 2 should succeed")
	}
	if _, ok := lim.Acquire(net.ParseIP("192.0.2.4"), false); ok {
		t.Fatal("should be rejected by GlobalMaxConn")
	}

	r1()
	r4, ok := lim.Acquire(net.ParseIP("192.0.2.4"), true)
	if !ok {
		t.Fatal("long stream should succeed after releasing previous long stream")
	}
	r2()
	r3()
	r4()
}

func TestLimiterZeroMeansUnlimited(t *testing.T) {
	lim := New(Config{})
	ip := net.ParseIP("127.0.0.1")
	releases := make([]func(), 0, 100)
	for i := 0; i < 100; i++ {
		rel, ok := lim.Acquire(ip, true)
		if !ok {
			t.Fatalf("acquire %d failed with zero limits", i)
		}
		releases = append(releases, rel)
	}
	for _, rel := range releases {
		rel()
	}
}

func TestLimiterConcurrentSafety(t *testing.T) {
	lim := New(Config{
		MaxConnPerIP:       5,
		MaxConnPerSubnet24: 10,
		GlobalMaxConn:      10,
		MaxLongStreams:     3,
	})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := net.IPv4(198, 51, 100, byte(id%4+1))
			for j := 0; j < 200; j++ {
				if rel, ok := lim.Acquire(ip, j%3 == 0); ok {
					rel()
				}
			}
		}(i)
	}
	wg.Wait()

	lim.mu.Lock()
	defer lim.mu.Unlock()
	if lim.global != 0 || lim.longCount != 0 {
		t.Fatalf("leaked slots: global=%d long=%d", lim.global, lim.longCount)
	}
}

func TestWrapListener(t *testing.T) {
	rawLN, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lim := New(Config{MaxConnPerIP: 1})
	ln := lim.WrapListener(rawLN, false)
	defer ln.Close()

	addr := ln.Addr().String()
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	// First client succeeds and stays accepted.
	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial 1 failed: %v", err)
	}
	defer c1.Close()

	var srv1 net.Conn
	select {
	case srv1 = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first accepted conn")
	}

	// Second client from same IP (127.0.0.1) is closed immediately by WrapListener.
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial 2 failed: %v", err)
	}
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := c2.Read(buf); err == nil {
		t.Fatal("expected rejected connection to be closed")
	}

	// Closing srv1 releases the slot so a third connection is accepted.
	_ = srv1.Close()
	c3, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial 3 failed: %v", err)
	}
	defer c3.Close()

	select {
	case srv3 := <-accepted:
		_ = srv3.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for third accepted conn after release")
	}
}
