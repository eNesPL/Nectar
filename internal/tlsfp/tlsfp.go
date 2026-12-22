package tlsfp

import (
	"net"
	"net/http"
)

// ParseClientHello parses a TLS ClientHello record or handshake payload and returns its JA4 fingerprint.
func ParseClientHello(data []byte) (string, error) { panic("TODO") }

// JA4H computes the JA4H HTTP request fingerprint.
func JA4H(r *http.Request) string { panic("TODO") }

// Listener wraps a TCP listener to peek ClientHello and record JA4 per connection.
type Listener struct{}

func WrapListener(ln net.Listener) *Listener { panic("TODO") }
func FromConn(conn net.Conn) string          { panic("TODO") }
