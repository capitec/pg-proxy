package proxy

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"pgproxy/internal/config"
)

// CancelRequest: [length][code=80877102][process id][secret key], the key
// 4 bytes long, or up to 256 in protocol 3.2. It arrives on a new
// connection, with no authentication: the key, which only the session's
// client was given (BackendKeyData), is the credential, as in Postgres,
// which serves it before TLS or pg_hba rules apply.
const (
	cancelRequestCode   = 80877102
	cancelRequestLen    = 16
	maxCancelRequestLen = 8 + 4 + 256
)

// backendKey is a session's BackendKeyData body (process id and secret key).
type backendKey string

// cancelRoute is where a client's CancelRequest goes besides its own
// backend: in shunt mode, the session's shunt connection, whose key the
// client never sees.
type cancelRoute struct {
	mu       sync.Mutex
	shuntKey []byte
}

func (r *cancelRoute) setShunt(key []byte) {
	r.mu.Lock()
	r.shuntKey = key
	r.mu.Unlock()
}

func (r *cancelRoute) shunt() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.shuntKey
}

// readCancelRequest reads a CancelRequest that begins conn, returning its
// key. Otherwise it returns a conn that replays what was read, and a nil key.
func readCancelRequest(conn net.Conn) (net.Conn, []byte, error) {
	head := make([]byte, 8)
	if _, err := io.ReadFull(conn, head[:4]); err != nil {
		return nil, nil, err
	}
	// Read the code only when the length allows a CancelRequest: a short
	// invalid startup must still be refused at once, not wait for more.
	if n := binary.BigEndian.Uint32(head[:4]); n < cancelRequestLen || n > maxCancelRequestLen {
		return &prefixedConn{Conn: conn, prefix: head[:4]}, nil, nil
	}
	if _, err := io.ReadFull(conn, head[4:]); err != nil {
		return nil, nil, err
	}
	if !isCancelRequest(head) {
		return &prefixedConn{Conn: conn, prefix: head}, nil, nil
	}
	key := make([]byte, binary.BigEndian.Uint32(head[:4])-8)
	if _, err := io.ReadFull(conn, key); err != nil {
		return nil, nil, err
	}
	return conn, key, nil
}

// isCancelRequest reports whether head (a startup packet's length and
// code) starts a CancelRequest.
func isCancelRequest(head []byte) bool {
	if len(head) < 8 {
		return false
	}
	n := binary.BigEndian.Uint32(head[:4])
	return n >= cancelRequestLen && n <= maxCancelRequestLen && binary.BigEndian.Uint32(head[4:8]) == cancelRequestCode
}

// noteBackendKey records the BackendKeyData body the backend gave the
// client on clientConn during startup.
func (p *Proxy) noteBackendKey(clientConn net.Conn, body []byte) {
	if len(body) >= 8 {
		p.backendKeys.Store(clientConn, backendKey(body))
	}
}

// registerCancelRoute makes a shunt-mode session reachable by CancelRequest
// under the key its client holds; the returned func undoes it.
func (p *Proxy) registerCancelRoute(clientConn net.Conn) func() {
	v, ok := p.backendKeys.Load(clientConn)
	if !ok {
		return func() {}
	}
	key, ok := v.(backendKey)
	if !ok {
		return func() {}
	}
	p.cancelRoutes.Store(key, &cancelRoute{})
	return func() { p.cancelRoutes.Delete(key) }
}

// noteShuntKey records the shunt connection's key for clientConn's session.
func (p *Proxy) noteShuntKey(clientConn net.Conn, body []byte) {
	if len(body) < 8 || clientConn == nil {
		return
	}
	v, ok := p.backendKeys.Load(clientConn)
	if !ok {
		return
	}
	key, ok := v.(backendKey)
	if !ok {
		return
	}
	if r, ok := p.cancelRoutes.Load(key); ok {
		if route, ok := r.(*cancelRoute); ok {
			route.setShunt(append([]byte(nil), body...))
		}
	}
}

// forwardCancel sends a client's CancelRequest to the backend, and in shunt
// mode to the shunt node too when the session has a shunt connection.
func (p *Proxy) forwardCancel(key []byte) {
	p.sendCancel(p.backendAddr, p.backendSSLMode, p.backendTLSConfig, key)
	if p.mode != config.ModeShunt {
		return
	}
	if r, ok := p.cancelRoutes.Load(backendKey(key)); ok {
		if route, ok := r.(*cancelRoute); ok && route.shunt() != nil {
			p.sendCancel(p.shuntAddr, p.shuntSSLMode, p.shuntTLSConfig, route.shunt())
		}
	}
}

func (p *Proxy) sendCancel(addr, sslMode string, cfg *tls.Config, key []byte) {
	conn, err := p.connectBackend(addr, sslMode, cfg)
	if err != nil {
		slog.Warn("could not forward cancel request", "backend", addr, "error", err)
		return
	}
	defer func() { _ = conn.Close() }()
	msg := make([]byte, 8+len(key))
	binary.BigEndian.PutUint32(msg[0:4], uint32(len(msg))) //nolint:gosec // G115: at most maxCancelRequestLen
	binary.BigEndian.PutUint32(msg[4:8], cancelRequestCode)
	copy(msg[8:], key)
	if _, err := conn.Write(msg); err != nil {
		slog.Warn("could not forward cancel request", "backend", addr, "error", err)
		return
	}
	// Postgres closes the connection once it has read the request; wait
	// briefly for that so the request is not cut off by our close.
	noteDeadlineErr(conn.SetReadDeadline(time.Now().Add(2 * time.Second)))
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		slog.Debug("cancel request delivered", "backend", addr)
	}
}
