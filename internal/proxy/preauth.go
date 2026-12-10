package proxy

import (
	"net"
	"time"
)

// preStartupTimeout bounds how long a new connection may take to begin its
// startup (TLS handshake included). A real client sends it at once; the
// full authentication deadline (authTimeout) applies from then on.
const preStartupTimeout = 10 * time.Second

// preAuthLimit is the number of connections allowed to be authenticating
// at once: maxPreAuth, or half the connection limit when unset, so clients
// that never log in cannot hold every slot.
func (p *Proxy) preAuthLimit() int {
	if p.maxPreAuth > 0 {
		return p.maxPreAuth
	}
	return max(p.maxConns/2, 1)
}

// acquirePreAuth takes an authenticating slot; false when all are taken.
func (p *Proxy) acquirePreAuth() bool {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	if p.preAuthConns >= p.preAuthLimit() {
		return false
	}
	p.preAuthConns++
	return true
}

func (p *Proxy) releasePreAuth() {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	p.preAuthConns--
}

// acquireIPSlot counts an open connection from the client's address (an
// IPv6 /64 counts as one), refusing it past MAX_CONNS_PER_IP (0: no limit).
func (p *Proxy) acquireIPSlot(clientAddr string) (key string, ok bool) {
	if p.maxConnsPerIP <= 0 {
		return "", true
	}
	ip, _, err := net.SplitHostPort(clientAddr)
	if err != nil || ip == "" {
		ip = clientAddr
	}
	key = rateLimitKey(ip)
	p.connMu.Lock()
	defer p.connMu.Unlock()
	if p.connsPerIP[key] >= p.maxConnsPerIP {
		return "", false
	}
	if p.connsPerIP == nil {
		p.connsPerIP = map[string]int{}
	}
	p.connsPerIP[key]++
	return key, true
}

func (p *Proxy) releaseIPSlot(key string) {
	if key == "" {
		return
	}
	p.connMu.Lock()
	defer p.connMu.Unlock()
	if p.connsPerIP[key] <= 1 {
		delete(p.connsPerIP, key)
	} else {
		p.connsPerIP[key]--
	}
}
