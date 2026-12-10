package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// PROXY protocol support (HAProxy spec, v1 and v2), for deployments behind a
// load balancer that hides the client address. AWS NLB with target_type=ip
// (and client IP preservation off) shows every client as the NLB's own
// address, so per-IP rate limiting and the audit trail see only the NLB.
//
// The header is read only from peers in PROXY_PROTOCOL_TRUSTED_CIDRS, and
// from those it is required. Anyone else's bytes are treated as PostgreSQL
// protocol, so a forged header from an untrusted client fails as a malformed
// startup instead of choosing its own address.

// proxyHeaderTimeout bounds reading the PROXY header.
const proxyHeaderTimeout = 10 * time.Second

// proxyV2Sig is the 12-byte PROXY protocol v2 signature.
var proxyV2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

// proxyV1MaxLen is the longest valid v1 header, CRLF included.
const proxyV1MaxLen = 107

// clientAddrConn reports the client address taken from a PROXY header.
type clientAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *clientAddrConn) RemoteAddr() net.Addr { return c.remote }

// proxyProtoTrusted reports whether addr is a peer whose PROXY header is read.
func (p *Proxy) proxyProtoTrusted(addr net.Addr) bool {
	if len(p.proxyProtoCIDRs) == 0 {
		return false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	for _, pfx := range p.proxyProtoCIDRs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// acceptProxyHeader reads the PROXY header a trusted peer must send and
// returns conn reporting the client address it carries. A LOCAL (v2) or
// UNKNOWN (v1) header, as sent by load balancer health checks, keeps the
// peer's own address.
func acceptProxyHeader(conn net.Conn) (net.Conn, error) {
	noteDeadlineErr(conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout)))
	defer func() { noteDeadlineErr(conn.SetReadDeadline(time.Time{})) }()

	first := make([]byte, 1)
	if _, err := io.ReadFull(conn, first); err != nil {
		return nil, fmt.Errorf("reading PROXY header: %w", err)
	}
	var remote net.Addr
	var err error
	switch first[0] {
	case proxyV2Sig[0]:
		remote, err = readProxyV2(conn)
	case 'P':
		remote, err = readProxyV1(conn)
	default:
		return nil, errors.New("PROXY header required from trusted peer, none sent")
	}
	if err != nil {
		return nil, err
	}
	if remote == nil {
		return conn, nil
	}
	return &clientAddrConn{Conn: conn, remote: remote}, nil
}

// readProxyV2 parses a v2 header whose first byte has been consumed.
func readProxyV2(conn net.Conn) (net.Addr, error) {
	hdr := make([]byte, 15)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, fmt.Errorf("reading PROXY v2 header: %w", err)
	}
	if !bytes.Equal(hdr[:11], proxyV2Sig[1:]) {
		return nil, errors.New("invalid PROXY v2 signature")
	}
	verCmd, fam := hdr[11], hdr[12]
	if verCmd>>4 != 2 {
		return nil, fmt.Errorf("unsupported PROXY version %d", verCmd>>4)
	}
	payload := make([]byte, binary.BigEndian.Uint16(hdr[13:15]))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, fmt.Errorf("reading PROXY v2 addresses: %w", err)
	}
	switch verCmd & 0x0F {
	case 0x0: // LOCAL: the proxy's own connection (health check)
		return nil, nil
	case 0x1: // PROXY
	default:
		return nil, fmt.Errorf("unsupported PROXY v2 command %d", verCmd&0x0F)
	}
	switch fam {
	case 0x11: // TCP over IPv4
		if len(payload) < 12 {
			return nil, errors.New("short PROXY v2 IPv4 address block")
		}
		ip, _ := netip.AddrFromSlice(payload[0:4])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, binary.BigEndian.Uint16(payload[8:10]))), nil
	case 0x21: // TCP over IPv6
		if len(payload) < 36 {
			return nil, errors.New("short PROXY v2 IPv6 address block")
		}
		ip, _ := netip.AddrFromSlice(payload[0:16])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, binary.BigEndian.Uint16(payload[32:34]))), nil
	default: // UNSPEC, UDP, UNIX: no usable TCP client address
		return nil, nil
	}
}

// readProxyV1 parses a v1 text header whose first byte ('P') has been consumed.
func readProxyV1(conn net.Conn) (net.Addr, error) {
	line := []byte{'P'}
	b := make([]byte, 1)
	for !bytes.HasSuffix(line, []byte("\r\n")) {
		if len(line) >= proxyV1MaxLen {
			return nil, errors.New("PROXY v1 header too long")
		}
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, fmt.Errorf("reading PROXY v1 header: %w", err)
		}
		line = append(line, b[0])
	}
	f := strings.Split(strings.TrimSuffix(string(line), "\r\n"), " ")
	if f[0] != "PROXY" || len(f) < 2 {
		return nil, errors.New("invalid PROXY v1 header")
	}
	if f[1] == "UNKNOWN" {
		return nil, nil
	}
	if (f[1] != "TCP4" && f[1] != "TCP6") || len(f) != 6 {
		return nil, errors.New("invalid PROXY v1 header")
	}
	ip, err := netip.ParseAddr(f[2])
	if err != nil || (f[1] == "TCP4") != ip.Is4() {
		return nil, errors.New("invalid PROXY v1 source address")
	}
	port, err := strconv.ParseUint(f[4], 10, 16)
	if err != nil {
		return nil, errors.New("invalid PROXY v1 source port")
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port))), nil
}

// rateLimitKey is the per-IP rate-limit bucket for ip: the address itself for
// IPv4, and the /64 for IPv6, since a single host is routinely given a whole
// /64 and could otherwise rotate through addresses to escape the limit.
func rateLimitKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	pfx, err := addr.Prefix(64)
	if err != nil {
		return ip
	}
	return pfx.String()
}
