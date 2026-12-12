// Package proxy implements the PostgreSQL wire protocol proxy with query analysis.
package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // G501: MD5 password auth is a Postgres protocol requirement, gated by ALLOW_MD5_AUTH
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pgproxy/internal/agent"
	"pgproxy/internal/cache"
	"pgproxy/internal/config"
	"pgproxy/internal/masking"
	"pgproxy/internal/reporter"

	"golang.org/x/time/rate"

	"github.com/jackc/pgx/v5/pgproto3"
	"golang.org/x/crypto/pbkdf2"
)

// Analysis timeout - queries that take longer than this will be allowed through
const analysisTimeout = 60 * time.Second

// TCP keepalive parameters.
// Probes start after tcpKeepaliveIdle of inactivity, repeat every tcpKeepaliveInterval,
// and the connection is declared dead after tcpKeepaliveCount consecutive failures.
const (
	tcpKeepaliveIdle     = 10 * time.Second
	tcpKeepaliveInterval = 10 * time.Second
	tcpKeepaliveCount    = 9
)

// Default TTL for cached approval decisions (24 hours)
const approvalCacheTTL = 24 * time.Hour

// defaultMaxMessageSize is the default per-message size limit (4 MiB).
// Configurable via MAX_MESSAGE_SIZE_MB. PostgreSQL's protocol allows up to 1 GiB,
// but a 4 MiB default matches typical OLTP workloads and limits DoS amplification (IPT-013).
const defaultMaxMessageSize = 4 * 1024 * 1024 // 4MB

// minStartupMessageLen is the smallest valid startup message: a 4-byte length
// followed by a 4-byte protocol version. Anything shorter would make the
// protocol-version read index past the end of the body and panic.
const minStartupMessageLen = 8

// Connection limit constants to prevent DoS attacks
const (
	// maxConcurrentConnections limits the total number of concurrent connections
	maxConcurrentConnections = 1000

	// authTimeout is the maximum time allowed for the authentication phase
	authTimeout = 30 * time.Second

	// defaultBackendDialTimeout bounds the TCP connect to a backend.
	defaultBackendDialTimeout = 10 * time.Second

	// defaultBackendStartupTimeout bounds a backend's TLS handshake, startup
	// and authentication, up to its first ReadyForQuery.
	defaultBackendStartupTimeout = 30 * time.Second
)

// Pre-compiled regexes for query fingerprinting
var (
	whitespaceRe = regexp.MustCompile(`\s+`)
	stringLitRe  = regexp.MustCompile(`'[^']*'`)
	numericLitRe = regexp.MustCompile(`\b\d+\.?\d*\b`)
	inClauseRe   = regexp.MustCompile(`(?i)\bIN\s*\(\s*\$\d+(?:\s*,\s*\$\d+)*\s*\)`)
)

// QueryMasker rewrites queries to mask sensitive data
type QueryMasker interface {
	RewriteQuery(ctx context.Context, query string) (string, error)
	IsEnabled() bool
}

// Authenticator validates client credentials and returns a session
type Authenticator interface {
	// ValidateToken validates a JWT token and returns a session if valid
	ValidateToken(ctx context.Context, token string) (AuthSession, error)
}

// AuthSession represents an authenticated user session
type AuthSession interface {
	GetUser() string
	GetEmail() string
	GetRoles() []string
}

// connContext holds per-connection metadata for audit trail
type connContext struct {
	database string
	username string
	clientIP string
	pgRole   string // per-user Postgres role (JWT mode with OIDC_ROLE_CLAIM)
	// analysisRole is the database role the client's queries run as when it
	// is not the service account: the client's own user in password mode, or
	// pgRole in JWT mode. Analysis tools only describe what it may read.
	analysisRole string
	expiresAt    time.Time // when a JWT session must close (zero: never)
	// sessionParams are the client's startup parameters as sent to the
	// backend (application_name, TimeZone, ...), lower-cased, without user
	// and database: the shunt session is opened with them too.
	sessionParams map[string]string
}

// extractIPFromAddr extracts the IP address from a net.Addr string (removes port)
func extractIPFromAddr(addr string) string {
	if tcpAddr, ok := net.ResolveTCPAddr("tcp", addr); ok == nil {
		return tcpAddr.IP.String()
	}
	// Fallback: try to split on colon (for IPv4)
	if idx := strings.LastIndex(addr, ":"); idx > 0 {
		return addr[:idx]
	}
	return addr
}

// isCleanClose reports whether err represents an intentional connection close
// rather than a genuine error. Covers io.EOF and TLS alert 90 (user_canceled),
// which clients send when deliberately closing a TLS session — semantically
// identical to io.EOF and should not be logged as an error.
func isCleanClose(err error) bool {
	if err == io.EOF {
		return true
	}
	var alert tls.AlertError
	return errors.As(err, &alert) && alert == 90
}

// tcpKeepaliveCfg is the keepalive configuration applied to all TCP connections.
var tcpKeepaliveCfg = net.KeepAliveConfig{
	Enable:   true,
	Idle:     tcpKeepaliveIdle,
	Interval: tcpKeepaliveInterval,
	Count:    tcpKeepaliveCount,
}

// Proxy handles PostgreSQL connections with query analysis.
type Proxy struct {
	listenAddr       string
	backendAddr      string
	backendSSLMode   string // SSL mode for backend connections (disable, require, verify-ca, verify-full)
	backendUser      string // Username for backend authentication (used with JWT auth)
	backendPassword  string // Password for backend authentication (used with JWT auth)
	backendDatabase  string // Database for proxy's metadata connection (NOT enforced on JWT clients; they choose their database)
	shuntAddr        string // Address of shunt node for rejected queries (shunt mode only)
	shuntSSLMode     string // SSL mode for shunt node connections
	shuntUser        string // Username for shunt node authentication
	shuntPassword    string // Password for shunt node authentication
	shuntDatabase    string // Database name for shunt node
	mode             config.ProxyMode
	analyzer         agent.Agent
	cache            cache.ApprovalCache
	reporter         reporter.Reporter
	metricsReporter  reporter.MetricsReporter // Optional metrics reporter for performance tracking
	masker           QueryMasker
	authenticator    Authenticator // Optional JWT authenticator for client connections
	allowedDatabases []string      // Optional list of databases JWT users can access (empty = allow all)
	queryFilter      *QueryFilter  // Optional filter to bypass analysis for certain patterns
	listenerMu       sync.Mutex
	listener         net.Listener
	closing          bool        // Close was called: ListenAndServe must not start
	tlsConfig        *tls.Config // TLS configuration for client connections
	requireClientTLS bool        // Require all clients to use TLS
	backendTLSConfig *tls.Config // TLS configuration for backend connections
	shuntTLSConfig   *tls.Config // TLS configuration for shunt connections

	// Message size limit
	maxMessageSize uint32

	// Whether to store raw SQL in the reporter (default: fingerprint only, IPT-016)
	storeRawQuery bool

	// Whether to allow MD5 password auth from clients (deprecated, IPT-018)
	allowMD5Auth                 bool
	allowInsecureBackendPassword bool
	// shuntAsServiceAccount keeps the old shunt identity in password mode:
	// shunted queries run as the shunt account, not the client's role.
	shuntAsServiceAccount bool
	// backendAuthStrict (BACKEND_AUTH_STRICT) sends a stored password in
	// cleartext or as MD5 only over verified TLS, and MD5 only with
	// ALLOW_MD5_AUTH, on the JWT and shunt logins.
	backendAuthStrict bool
	authWarnings      sync.Map // warnOnce keys already logged

	backendKeys  sync.Map // client net.Conn -> backendKey it was given
	audit        auditQueue
	cancelRoutes sync.Map // backendKey -> *cancelRoute (shunt mode)

	// Backend connect and startup bounds (0 = default)
	backendDialTimeout    time.Duration
	backendStartupTimeout time.Duration
	session               SessionPolicy // JWT session settings
	analysisFailClosed    bool          // refuse queries when LLM analysis fails

	// Connection limiting
	connMu       sync.Mutex
	activeConns  int
	maxConns     int
	preAuthConns int            // connections not yet authenticated
	maxPreAuth   int            // MAX_PREAUTH_CONNS (0: half of maxConns)
	connsPerIP   map[string]int // open connections per client address
	// maxConnsPerIP (MAX_CONNS_PER_IP) caps open connections per client
	// address (0: no limit).
	maxConnsPerIP int

	// Per-IP rate limiting (IPT-012)
	ipLimiterMu     sync.Mutex
	ipLimiters      map[string]*ipLimiterEntry
	maxConnsPerIPpm int // max new connections per IP per minute (0 = disabled)

	// Peers whose PROXY protocol header is read (empty = PROXY protocol off)
	proxyProtoCIDRs []netip.Prefix

	// Connection contexts for audit trail
	connContexts sync.Map // map[net.Conn]*connContext
}

type ipLimiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// Config holds the configuration for creating a new Proxy.
type Config struct {
	ListenAddr                   string
	BackendAddr                  string
	BackendSSLMode               string // SSL mode for backend connections
	BackendUser                  string // Username for backend authentication (used with JWT auth)
	BackendPassword              string // Password for backend authentication (used with JWT auth)
	BackendDatabase              string // Database for proxy's metadata connection (NOT enforced on JWT clients)
	ShuntAddr                    string // Address of shunt node for rejected queries (shunt mode only)
	ShuntSSLMode                 string // SSL mode for shunt node connections
	ShuntUser                    string // Username for shunt node authentication
	ShuntPassword                string // Password for shunt node authentication
	ShuntDatabase                string // Database name for shunt node
	Mode                         config.ProxyMode
	Analyzer                     agent.Agent
	Cache                        cache.ApprovalCache
	Reporter                     reporter.Reporter
	MetricsReporter              reporter.MetricsReporter // Optional metrics reporter for performance tracking
	Masker                       QueryMasker
	Authenticator                Authenticator // Optional JWT authenticator for client connections
	AllowedDatabases             []string      // Optional list of databases JWT users can access (empty = allow all)
	QueryFilter                  *QueryFilter  // Optional filter to bypass analysis for certain patterns
	TLSConfig                    *tls.Config   // TLS configuration for client connections (optional)
	RequireClientTLS             bool          // Require all clients to use TLS
	BackendTLSConfig             *tls.Config   // TLS configuration for backend connections (optional)
	ShuntTLSConfig               *tls.Config   // TLS configuration for shunt connections (optional)
	MaxConnsPerIPPerMin          int           // Max new connections per source IP per minute (0 = disabled)
	MaxPreAuthConns              int           // Max connections authenticating at once (0 = half the connection limit)
	MaxConnsPerIP                int           // Max open connections per source IP (0 = no limit)
	MaxMessageSize               uint32        // Max PostgreSQL message size in bytes (0 = use defaultMaxMessageSize)
	StoreRawQuery                bool          // Store raw SQL in reporter/cache (default: fingerprint only)
	AllowMD5Auth                 bool          // Allow MD5 password authentication (deprecated, default: false)
	AllowInsecureBackendPassword bool          // Allow sending the backend/shunt password in cleartext without TLS
	ShuntAsServiceAccount        bool          // Password mode: run shunted queries as the shunt account (SHUNT_RUN_AS_SERVICE_ACCOUNT)
	BackendAuthStrict            bool          // Proxy logins: password only over verified TLS, MD5 only with AllowMD5Auth (BACKEND_AUTH_STRICT)
	BackendDialTimeout           time.Duration // TCP connect timeout for backend/shunt (0 = 10s)
	BackendStartupTimeout        time.Duration // Deadline for backend TLS, startup and auth (0 = 30s)
	// Peers that must send a PROXY protocol header (empty = PROXY protocol off)
	ProxyProtocolTrustedCIDRs []netip.Prefix
	Session                   SessionPolicy // JWT session settings (TLS, lifetime, per-user roles)
	AnalysisFailClosed        bool          // Refuse a query when LLM analysis fails (ANALYSIS_FAILURE_MODE=closed)
}

// New creates a new Proxy with the given configuration.
func New(cfg Config) *Proxy {
	return &Proxy{
		listenAddr:                   cfg.ListenAddr,
		backendAddr:                  cfg.BackendAddr,
		backendSSLMode:               cfg.BackendSSLMode,
		backendUser:                  cfg.BackendUser,
		backendPassword:              cfg.BackendPassword,
		backendDatabase:              cfg.BackendDatabase,
		shuntAddr:                    cfg.ShuntAddr,
		shuntSSLMode:                 cfg.ShuntSSLMode,
		shuntUser:                    cfg.ShuntUser,
		shuntPassword:                cfg.ShuntPassword,
		shuntDatabase:                cfg.ShuntDatabase,
		mode:                         cfg.Mode,
		analyzer:                     cfg.Analyzer,
		cache:                        cfg.Cache,
		reporter:                     cfg.Reporter,
		metricsReporter:              cfg.MetricsReporter,
		masker:                       cfg.Masker,
		authenticator:                cfg.Authenticator,
		allowedDatabases:             cfg.AllowedDatabases,
		queryFilter:                  cfg.QueryFilter,
		tlsConfig:                    cfg.TLSConfig,
		requireClientTLS:             cfg.RequireClientTLS,
		backendTLSConfig:             cfg.BackendTLSConfig,
		shuntTLSConfig:               cfg.ShuntTLSConfig,
		maxConns:                     maxConcurrentConnections,
		ipLimiters:                   make(map[string]*ipLimiterEntry),
		maxConnsPerIPpm:              cfg.MaxConnsPerIPPerMin,
		maxPreAuth:                   cfg.MaxPreAuthConns,
		maxConnsPerIP:                cfg.MaxConnsPerIP,
		maxMessageSize:               cfg.MaxMessageSize,
		storeRawQuery:                cfg.StoreRawQuery,
		allowMD5Auth:                 cfg.AllowMD5Auth,
		allowInsecureBackendPassword: cfg.AllowInsecureBackendPassword,
		shuntAsServiceAccount:        cfg.ShuntAsServiceAccount,
		backendAuthStrict:            cfg.BackendAuthStrict,
		backendDialTimeout:           cfg.BackendDialTimeout,
		backendStartupTimeout:        cfg.BackendStartupTimeout,
		proxyProtoCIDRs:              cfg.ProxyProtocolTrustedCIDRs,
		session:                      cfg.Session,
		analysisFailClosed:           cfg.AnalysisFailClosed,
	}
}

func (p *Proxy) dialTimeout() time.Duration {
	if p.backendDialTimeout <= 0 {
		return defaultBackendDialTimeout
	}
	return p.backendDialTimeout
}

func (p *Proxy) startupTimeout() time.Duration {
	if p.backendStartupTimeout <= 0 {
		return defaultBackendStartupTimeout
	}
	return p.backendStartupTimeout
}

// ListenAndServe starts the proxy server and blocks until it's stopped.
func (p *Proxy) ListenAndServe() error {
	lc := net.ListenConfig{KeepAliveConfig: tcpKeepaliveCfg}
	listener, err := lc.Listen(context.Background(), "tcp", p.listenAddr)
	if err != nil {
		return err
	}
	p.listenerMu.Lock()
	if p.closing {
		p.listenerMu.Unlock()
		_ = listener.Close()
		return nil
	}
	p.listener = listener
	p.listenerMu.Unlock()

	if p.maxConnsPerIPpm > 0 {
		go func() {
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			for range ticker.C {
				p.evictStaleLimiters()
			}
		}()
	}

	var backoff time.Duration
	for {
		clientConn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			// Without a pause, errors such as EMFILE (out of file descriptors)
			// made this loop spin at 100% CPU and flood the log.
			backoff = nextAcceptBackoff(backoff)
			slog.Error("failed to accept connection", "error", err, "retry_in", backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		go p.handleConnection(clientConn)
	}
}

// nextAcceptBackoff doubles the accept-retry delay from 5ms up to 1s.
func nextAcceptBackoff(d time.Duration) time.Duration {
	if d == 0 {
		return 5 * time.Millisecond
	}
	if d *= 2; d > time.Second {
		return time.Second
	}
	return d
}

// Close stops the proxy server.
func (p *Proxy) Close() error {
	p.listenerMu.Lock()
	defer p.listenerMu.Unlock()
	p.closing = true
	if p.listener != nil {
		return p.listener.Close()
	}
	return nil
}

// Shutdown stops accepting connections and waits until the open sessions
// end or ctx is done. It returns the number of sessions still open.
func (p *Proxy) Shutdown(ctx context.Context) int {
	if err := p.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		slog.Warn("failed to close listener", "error", err)
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		n := p.ActiveConnections()
		if n == 0 {
			return 0
		}
		select {
		case <-ctx.Done():
			return n
		case <-ticker.C:
		}
	}
}

// FlushReports stops accepting audit and metrics writes and waits up to
// timeout for the queued ones. Call it after the sessions have ended and
// before closing the reporters.
func (p *Proxy) FlushReports(timeout time.Duration) {
	p.audit.close(timeout)
}

// msgSizeLimit returns the effective per-message size limit.
func (p *Proxy) msgSizeLimit() uint32 {
	if p.maxMessageSize == 0 {
		return defaultMaxMessageSize
	}
	return p.maxMessageSize
}

// maxIPLimiters bounds the per-IP limiter map. Stale entries are otherwise
// only evicted every 5 minutes, so a client cycling through source
// addresses could grow it without limit in between.
const maxIPLimiters = 100_000

// getIPLimiter returns the rate.Limiter for the given IP, creating one if needed.
// Limiters allow maxConnsPerIPpm new connections per minute with a burst of 5.
func (p *Proxy) getIPLimiter(ip string) *rate.Limiter {
	p.ipLimiterMu.Lock()
	defer p.ipLimiterMu.Unlock()

	entry, ok := p.ipLimiters[ip]
	if !ok {
		if len(p.ipLimiters) >= maxIPLimiters {
			p.shrinkIPLimitersLocked()
		}
		r := rate.Limit(float64(p.maxConnsPerIPpm) / 60.0)
		entry = &ipLimiterEntry{limiter: rate.NewLimiter(r, 5)}
		p.ipLimiters[ip] = entry
	}
	entry.lastSeen = time.Now()
	return entry.limiter
}

// shrinkIPLimitersLocked makes room in a full limiter map: entries idle for a
// minute go first, then arbitrary ones down to three quarters of the cap, so
// the cost is amortised over many inserts. Called with ipLimiterMu held.
func (p *Proxy) shrinkIPLimitersLocked() {
	cutoff := time.Now().Add(-time.Minute)
	for ip, entry := range p.ipLimiters {
		if entry.lastSeen.Before(cutoff) {
			delete(p.ipLimiters, ip)
		}
	}
	for ip := range p.ipLimiters {
		if len(p.ipLimiters) <= maxIPLimiters*3/4 {
			break
		}
		delete(p.ipLimiters, ip)
	}
}

// evictStaleLimiters removes IP limiter entries that have been idle for >5 minutes.
func (p *Proxy) evictStaleLimiters() {
	p.ipLimiterMu.Lock()
	defer p.ipLimiterMu.Unlock()
	cutoff := time.Now().Add(-5 * time.Minute)
	for ip, entry := range p.ipLimiters {
		if entry.lastSeen.Before(cutoff) {
			delete(p.ipLimiters, ip)
		}
	}
}

// acquireConnection attempts to acquire a connection slot.
// Returns true if successful, false if at capacity.
func (p *Proxy) acquireConnection() bool {
	p.connMu.Lock()
	defer p.connMu.Unlock()

	if p.activeConns >= p.maxConns {
		return false
	}
	p.activeConns++
	return true
}

// activeConnCount returns the current number of active connections.
func (p *Proxy) activeConnCount() int {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	return p.activeConns
}

// releaseConnection releases a connection slot.
func (p *Proxy) releaseConnection() {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	p.activeConns--
}

// ActiveConnections returns the current number of active connections.
func (p *Proxy) ActiveConnections() int {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	return p.activeConns
}

// handleSSLNegotiation handles the PostgreSQL SSL/TLS negotiation protocol.
// PostgreSQL clients send an SSL request before the startup message if they want TLS.
// The server responds with 'S' (yes) or 'N' (no), then upgrades the connection or proceeds normally.
//
// SSL Request format: [length=8][protocol=80877103]
func (p *Proxy) handleSSLNegotiation(clientConn net.Conn) (net.Conn, error) {
	// Read the first message length (4 bytes)
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, lenBuf); err != nil {
		return nil, fmt.Errorf("failed to read message length: %w", err)
	}
	msgLen := binary.BigEndian.Uint32(lenBuf)

	// Check if this could be an SSL request (length should be 8)
	if msgLen != 8 {
		// A CancelRequest is served without TLS, as Postgres does: drivers
		// before libpq 17 send it in plaintext, and it carries no secret
		// but the key the session's own client holds.
		if msgLen >= cancelRequestLen && msgLen <= maxCancelRequestLen {
			protoBuf := make([]byte, 4)
			if _, err := io.ReadFull(clientConn, protoBuf); err != nil {
				return nil, fmt.Errorf("failed to read protocol version: %w", err)
			}
			lenBuf = append(lenBuf, protoBuf...)
			if isCancelRequest(lenBuf) {
				return &prefixedConn{Conn: clientConn, prefix: lenBuf}, nil
			}
		}
		// Not an SSL request, this is the start of a regular startup message
		// If TLS is required, reject the connection
		if p.requireClientTLS {
			slog.Warn("rejecting non-TLS connection (TLS is required)",
				"client", clientConn.RemoteAddr().String(),
			)
			return nil, fmt.Errorf("TLS is required for all client connections")
		}
		// We need to create a reader that includes the length we already read
		return &prefixedConn{
			Conn:   clientConn,
			prefix: lenBuf,
		}, nil
	}

	// Read the protocol version (4 bytes)
	protoBuf := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, protoBuf); err != nil {
		return nil, fmt.Errorf("failed to read protocol version: %w", err)
	}
	protoVersion := binary.BigEndian.Uint32(protoBuf)

	// Check if this is an SSL request
	if protoVersion != sslRequestCode {
		// Not an SSL request, restore both buffers for next read
		// If TLS is required, reject the connection
		if p.requireClientTLS {
			slog.Warn("rejecting non-TLS connection (TLS is required)",
				"client", clientConn.RemoteAddr().String(),
			)
			return nil, fmt.Errorf("TLS is required for all client connections")
		}
		return &prefixedConn{
			Conn:   clientConn,
			prefix: append(lenBuf, protoBuf...),
		}, nil
	}

	// This is an SSL request
	slog.Debug("SSL request received from client")

	// If TLS is configured, accept SSL and upgrade the connection
	if p.tlsConfig != nil {
		slog.Debug("accepting SSL request, upgrading to TLS")
		// Respond with 'S' to indicate we support SSL
		if _, err := clientConn.Write([]byte{'S'}); err != nil {
			return nil, fmt.Errorf("failed to send SSL accept: %w", err)
		}

		// Upgrade the connection to TLS
		// No request context exists yet: the handshake is bounded by the
		// authentication deadline handleConnection set on clientConn.
		tlsConn := tls.Server(clientConn, p.tlsConfig)
		if err := tlsConn.HandshakeContext(context.Background()); err != nil {
			return nil, fmt.Errorf("TLS handshake failed: %w", err)
		}

		slog.Info("TLS connection established", "client", clientConn.RemoteAddr().String())
		return tlsConn, nil
	}

	// TLS not configured, deny SSL request
	slog.Debug("denying SSL request (TLS not configured)")
	if _, err := clientConn.Write([]byte{'N'}); err != nil {
		return nil, fmt.Errorf("failed to send SSL deny: %w", err)
	}

	return clientConn, nil
}

// isTLSConn reports whether conn is a client TLS connection, possibly
// wrapped in a prefixedConn.
func isTLSConn(conn net.Conn) bool {
	if pc, ok := conn.(*prefixedConn); ok {
		conn = pc.Conn
	}
	_, ok := conn.(*tls.Conn)
	return ok
}

// prefixedConn wraps a net.Conn and prepends some bytes to the first Read call.
// This is used when we've already read some bytes to check for SSL requests.
type prefixedConn struct {
	net.Conn
	prefix     []byte
	prefixRead bool
}

func (c *prefixedConn) Read(b []byte) (int, error) {
	if !c.prefixRead && len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		if n < len(c.prefix) {
			c.prefix = c.prefix[n:]
		} else {
			c.prefixRead = true
		}
		return n, nil
	}
	return c.Conn.Read(b)
}

// connectBackend establishes a connection to a backend PostgreSQL server with optional SSL/TLS.
// The returned connection carries a deadline covering the TLS handshake and the
// startup/authentication exchange that follows; the caller clears it once the
// backend has sent ReadyForQuery.
func (p *Proxy) connectBackend(addr, sslMode string, tlsConfig *tls.Config) (net.Conn, error) {
	// Establish TCP connection with keepalives enabled. Without a timeout a
	// blackholed backend pinned the client's slot for the OS connect timeout.
	d := &net.Dialer{KeepAliveConfig: tcpKeepaliveCfg, Timeout: p.dialTimeout()}
	deadline := time.Now().Add(p.startupTimeout())
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s: %w", addr, err)
	}
	noteDeadlineErr(conn.SetDeadline(deadline))

	// If SSL is disabled, return plain connection
	if sslMode == "disable" || sslMode == "" {
		slog.Debug("backend connection established (no SSL)", "addr", addr)
		return conn, nil
	}

	// Send SSL request to backend
	// SSL request: [length=8][protocol=80877103]
	sslRequest := make([]byte, 8)
	binary.BigEndian.PutUint32(sslRequest[0:4], 8)
	binary.BigEndian.PutUint32(sslRequest[4:8], sslRequestCode)

	if _, err := conn.Write(sslRequest); err != nil {
		_ = conn.Close() // Best effort close in error path
		return nil, fmt.Errorf("failed to send SSL request to backend: %w", err)
	}

	// Read SSL response (single byte: 'S' or 'N')
	response := make([]byte, 1)
	if _, err := io.ReadFull(conn, response); err != nil {
		_ = conn.Close() // Best effort close in error path
		return nil, fmt.Errorf("failed to read SSL response from backend: %w", err)
	}

	// Check backend's SSL support
	if response[0] != 'S' {
		_ = conn.Close() // Best effort close in error path
		if sslMode == "require" || sslMode == "verify-ca" || sslMode == "verify-full" {
			return nil, fmt.Errorf("backend does not support SSL (sslmode=%s required)", sslMode)
		}
		// For other modes, fall back to non-SSL
		slog.Warn("backend does not support SSL, using plain connection", "addr", addr)
		plain, err := d.Dial("tcp", addr)
		if err != nil {
			return nil, err
		}
		noteDeadlineErr(plain.SetDeadline(deadline))
		return plain, nil
	}

	// Backend accepts SSL, upgrade connection
	if tlsConfig == nil {
		// sslmode=require: encrypt but do not verify (libpq semantics).
		// sslmode=verify-ca / verify-full: full verification — callers should
		// supply an explicit tlsConfig with RootCAs set via PG_BACKEND_CA_PATH.
		tlsConfig = &tls.Config{
			InsecureSkipVerify: sslMode == "require", //nolint:gosec // intentional libpq require semantics
			MinVersion:         tls.VersionTLS12,
		}
	}

	// Bounded by the startup deadline set on conn above; there is no
	// request context to thread here.
	tlsConn := tls.Client(conn, tlsConfig)
	if err := tlsConn.HandshakeContext(context.Background()); err != nil {
		_ = conn.Close() // Best effort close in error path
		return nil, fmt.Errorf("TLS handshake with backend failed: %w", err)
	}

	slog.Debug("backend SSL connection established", "addr", addr, "sslmode", sslMode)
	return tlsConn, nil
}

func (p *Proxy) handleConnection(rawConn net.Conn) {
	clientAddr := rawConn.RemoteAddr().String()

	// A panic in one connection must never take down the whole proxy. This defer
	// is registered first so it runs last, after the cleanup defers below.
	defer func() {
		if r := recover(); r != nil {
			slog.Error("panic in connection handler", "client", clientAddr, "panic", r, "stack", string(debug.Stack()))
		}
	}()

	clientConn := rawConn
	defer func() {
		if clientConn != nil {
			// Clean up connection context to prevent memory leaks
			p.connContexts.Delete(clientConn)

			if err := clientConn.Close(); err != nil {
				slog.Debug("failed to close client connection", "error", err)
			}
		}
		// handleSSLNegotiation returns a nil or wrapping conn; always close the
		// original socket too, or it leaks until the garbage collector finds it.
		if clientConn != rawConn {
			_ = rawConn.Close()
		}
	}()

	// Behind a trusted load balancer the client address comes from its PROXY
	// header; clientConn then reports it, for rate limiting and the audit trail.
	if p.proxyProtoTrusted(rawConn.RemoteAddr()) {
		conn, err := acceptProxyHeader(rawConn)
		if err != nil {
			slog.Warn("rejecting connection from trusted proxy peer", "peer", clientAddr, "error", err)
			return
		}
		clientConn = conn
		clientAddr = conn.RemoteAddr().String()
	}

	// Per-IP rate limit — checked before TLS handshake or backend dial (IPT-012).
	if p.maxConnsPerIPpm > 0 {
		ip, _, err := net.SplitHostPort(clientAddr)
		if err != nil || ip == "" {
			ip = clientAddr
		}
		if !p.getIPLimiter(rateLimitKey(ip)).Allow() {
			slog.Warn("connection rejected: per-IP rate limit exceeded", "client", clientAddr)
			errMsg := createConnLimitErrorResponse("rate limit exceeded", "Too many connection attempts from your IP, please slow down")
			writeBestEffort(clientConn, errMsg)
			return
		}
	}

	// Check connection limit
	if !p.acquireConnection() {
		slog.Warn("connection rejected: max connections reached",
			"client", clientAddr,
			"active", p.activeConnCount(),
			"max", p.maxConns,
		)
		// Send error to client before closing
		errMsg := createConnLimitErrorResponse("connection limit exceeded", "Too many active connections, please try again later")
		writeBestEffort(clientConn, errMsg) // Best effort write in error path
		return
	}
	defer p.releaseConnection()

	ipKey, ok := p.acquireIPSlot(clientAddr)
	if !ok {
		slog.Warn("connection rejected: too many open connections from this address", "client", clientAddr, "max", p.maxConnsPerIP)
		writeBestEffort(clientConn, createConnLimitErrorResponse("connection limit exceeded", "Too many open connections from your IP"))
		return
	}
	defer p.releaseIPSlot(ipKey)

	// Unauthenticated connections get only part of the slots, so clients
	// that never log in cannot lock everyone else out.
	if !p.acquirePreAuth() {
		slog.Warn("connection rejected: too many connections authenticating", "client", clientAddr, "max", p.preAuthLimit())
		writeBestEffort(clientConn, createConnLimitErrorResponse("connection limit exceeded", "Too many connections are logging in, please try again later"))
		return
	}
	preAuth := true
	endPreAuth := func() {
		if preAuth {
			preAuth = false
			p.releasePreAuth()
		}
	}
	defer endPreAuth()

	slog.Debug("new connection", "client", clientAddr, "mode", p.mode, "active_conns", p.activeConnCount())

	// Set authentication timeout to prevent slowloris attacks: the startup
	// must begin within preStartupTimeout, and authentication end within
	// authTimeout.
	connStart := time.Now()
	noteDeadlineErr(clientConn.SetDeadline(connStart.Add(preStartupTimeout)))

	// Handle SSL negotiation
	var err error
	clientConn, err = p.handleSSLNegotiation(clientConn)
	if err != nil {
		// EOF during initial handshake is expected for TCP health checks (e.g., AWS NLB)
		// Log at debug level to avoid flooding logs
		if err.Error() == "failed to read message length: EOF" {
			slog.Debug("connection closed during handshake (likely health check)", "client", clientAddr)
		} else if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
			// A client that opened a connection and never started up:
			// scanners and some health checks. Not the proxy's fault.
			slog.Warn("client did not start up in time", "client", clientAddr, "timeout", preStartupTimeout)
		} else {
			slog.Error("SSL negotiation failed", "client", clientAddr, "error", err)
		}
		return
	}

	// A CancelRequest is forwarded before any authentication: its key is
	// the credential.
	clientConn, cancelKey, err := readCancelRequest(clientConn)
	if err != nil {
		slog.Debug("reading client startup failed", "client", clientAddr, "error", err)
		return
	}
	if cancelKey != nil {
		slog.Info("forwarding cancel request", "client", clientAddr)
		p.forwardCancel(cancelKey)
		return
	}
	noteDeadlineErr(clientConn.SetDeadline(connStart.Add(authTimeout)))

	// If JWT authentication is enabled, authenticate first before connecting to backend
	var authSession AuthSession
	var startupBody []byte
	var lenBuf []byte
	if p.authenticator != nil {
		authSession, startupBody, lenBuf, err = p.authenticateClient(clientConn)
		if err != nil {
			slog.Warn("client authentication failed", "client", clientAddr, "error", err)
			return
		}
		slog.Info("client authenticated via JWT",
			"client", clientAddr,
			"user", authSession.GetUser(),
			"roles", authSession.GetRoles(),
		)
	}
	if p.authenticator == nil {
		// Read the startup before dialling: a client that connects and stays
		// silent must not hold a backend connection for the auth timeout.
		lenBuf, startupBody, err = readClientStartup(clientConn)
		if err != nil {
			slog.Warn("reading client startup failed", "client", clientAddr, "error", err)
			return
		}
	}

	// Connect to primary (fast) backend with SSL support
	serverConn, err := p.connectBackend(p.backendAddr, p.backendSSLMode, p.backendTLSConfig)
	if err != nil {
		errID := newErrorID()
		slog.Error("failed to connect to backend", "backend", p.backendAddr, "error", err, "error_id", errID)
		writeBestEffort(clientConn, createStartupFailedResponse(errID))
		return
	}
	// closeReason and clientDatabase are declared here so the defer below captures
	// them by reference and sees their final values when it actually executes.
	var closeReason string
	var clientDatabase string
	defer func() {
		slog.Debug("closing backend connection",
			"backend", p.backendAddr,
			"database", clientDatabase,
			"reason", closeReason,
		)
		if err := serverConn.Close(); err != nil {
			slog.Debug("failed to close server connection", "error", err)
		}
	}()

	// Phase 1: Handle startup with raw bytes until ReadyForQuery
	// This authenticates with the primary backend and returns the client's requested database
	if p.authenticator != nil {
		// Use pre-parsed startup data for authenticated connections
		// Inject JWT user email into application_name for audit visibility
		db, err := p.proxyStartupPhaseWithAuth(clientConn, serverConn, startupBody, authSession)
		if err != nil {
			slog.Error("startup phase failed", "client", clientAddr, "error", err)
			return
		}
		clientDatabase = db
	} else {
		db, err := p.forwardStartupPhase(clientConn, serverConn, lenBuf, startupBody)
		if err != nil {
			slog.Error("startup phase failed", "client", clientAddr, "error", err)
			return
		}
		clientDatabase = db
	}

	slog.Debug("authentication complete", "client", clientAddr, "database", clientDatabase)
	endPreAuth()
	defer p.backendKeys.Delete(clientConn)
	if p.mode == config.ModeShunt {
		defer p.registerCancelRoute(clientConn)()
	}

	// Clear the authentication timeout - connection is now authenticated
	noteDeadlineErr(clientConn.SetDeadline(time.Time{}))
	noteDeadlineErr(serverConn.SetDeadline(time.Time{}))

	// Eagerly load and cache metadata for this database in the background
	// This ensures metadata is saved to Valkey soon after connection,
	// not waiting for the first analyzed query (which might never come if only system queries are run)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("panic in metadata prewarm", "database", clientDatabase, "panic", r)
			}
		}()
		p.prewarmMetadataCache(clientDatabase)
	}()

	// Phase 2: Use pgproto3 for parsed message handling (query interception)
	// Pass the client's database for per-database metadata caching
	if p.mode == config.ModeShunt {
		closeReason = p.proxyQueryPhaseShunt(clientConn, serverConn, clientDatabase)
	} else {
		closeReason = p.proxyQueryPhase(clientConn, serverConn, clientDatabase)
	}

	slog.Info("connection closed", "client", clientAddr, "database", clientDatabase, "reason", closeReason)
}

// proxyStartupPhase handles startup and authentication using raw byte proxying.
// This ensures all auth mechanisms (SCRAM, MD5, cleartext) work correctly.
// Returns the client's requested database and any error.
// TODO: Return username as well for better audit trail
func (p *Proxy) proxyStartupPhase(clientConn, serverConn net.Conn) (string, error) {
	lenBuf, startupBody, err := readClientStartup(clientConn)
	if err != nil {
		return "", err
	}
	return p.forwardStartupPhase(clientConn, serverConn, lenBuf, startupBody)
}

// readClientStartup reads and validates the client's startup message,
// declining a (second) SSLRequest first. Nothing is sent to any backend, so a
// client that never completes its startup costs no backend connection.
func readClientStartup(clientConn net.Conn) (lenBuf, startupBody []byte, err error) {
	// First, handle the startup message which has a different format (no type byte)
	// Startup message: [int32 length][int32 protocol version][params...]

	// Read startup message length
	lenBuf = make([]byte, 4)
	if _, err := io.ReadFull(clientConn, lenBuf); err != nil {
		return nil, nil, err
	}
	startupLen := binary.BigEndian.Uint32(lenBuf)
	if startupLen < minStartupMessageLen || startupLen > maxStartupPacketLen {
		return nil, nil, fmt.Errorf("invalid startup message size: %d", startupLen)
	}

	// Read rest of startup message
	startupBody = make([]byte, startupLen-4)
	if _, err := io.ReadFull(clientConn, startupBody); err != nil {
		return nil, nil, err
	}

	// Check if this is an SSL request (protocol version 80877103)
	protocolVersion := binary.BigEndian.Uint32(startupBody[:4])
	if protocolVersion == sslRequestCode {
		// SSL request - deny it
		slog.Debug("SSL request received, denying")
		writeBestEffort(clientConn, []byte{'N'})

		// Now read the real startup message
		if _, err := io.ReadFull(clientConn, lenBuf); err != nil {
			return nil, nil, err
		}
		startupLen = binary.BigEndian.Uint32(lenBuf)
		if startupLen < minStartupMessageLen || startupLen > maxStartupPacketLen {
			return nil, nil, fmt.Errorf("invalid startup message size: %d", startupLen)
		}
		startupBody = make([]byte, startupLen-4)
		if _, err := io.ReadFull(clientConn, startupBody); err != nil {
			return nil, nil, err
		}
	}

	if parseStartupParams(startupBody).ProtocolVersion == 0 {
		return nil, nil, fmt.Errorf("failed to parse startup parameters: invalid or malformed message")
	}
	return lenBuf, startupBody, nil
}

// forwardStartupPhase sends a startup message already read by
// readClientStartup to the backend and relays authentication until
// ReadyForQuery. Returns the client's requested database.
func (p *Proxy) forwardStartupPhase(clientConn, serverConn net.Conn, lenBuf, startupBody []byte) (string, error) {
	// Parse startup params to extract database and username
	params := parseStartupParams(startupBody)
	if params.ProtocolVersion == 0 {
		return "", fmt.Errorf("failed to parse startup parameters: invalid or malformed message")
	}
	clientDatabase := params.Database
	if clientDatabase == "" {
		clientDatabase = "postgres" // PostgreSQL default database
	}

	// Store connection context for audit trail
	clientIP := extractIPFromAddr(clientConn.RemoteAddr().String())
	p.connContexts.Store(clientConn, &connContext{
		database: clientDatabase,
		username: params.User,
		clientIP: clientIP,
		// The client authenticates to the backend as this user.
		analysisRole:  params.User,
		sessionParams: sessionParams(params.Options, false),
	})

	// Log startup params
	logStartupParams(startupBody)

	slog.Debug("forwarding client startup to backend",
		"backend_addr", p.backendAddr,
		"backend_sslmode", p.backendSSLMode,
		"forwarded_params", startupParamsMap(startupBody),
	)

	// Forward startup to server as a single write so the entire message is sent
	// in one TLS record. Some backends (e.g. Redshift with IDP auth) close the
	// connection when the startup is split across multiple TLS records.
	startupMsg := make([]byte, len(lenBuf)+len(startupBody))
	copy(startupMsg, lenBuf)
	copy(startupMsg[len(lenBuf):], startupBody)
	if _, err := serverConn.Write(startupMsg); err != nil {
		return "", fmt.Errorf("failed to forward startup: %w", err)
	}

	// Now proxy raw messages until ReadyForQuery
	header := make([]byte, 5)
	// filteredPLUS: SCRAM-SHA-256-PLUS was removed from the backend's offer,
	// so the client's channel-binding flag is rewritten (see below).
	filteredPLUS := false
	for {
		// Read server message
		if _, err := io.ReadFull(serverConn, header); err != nil {
			return "", err
		}

		msgType := header[0]
		msgLen := binary.BigEndian.Uint32(header[1:5])
		if msgLen < 4 || msgLen > p.msgSizeLimit() {
			return "", fmt.Errorf("invalid server message size: %d", msgLen)
		}
		body := make([]byte, msgLen-4)
		if len(body) > 0 {
			if _, err := io.ReadFull(serverConn, body); err != nil {
				return "", err
			}
		}

		logServerRawMessage(msgType, body)
		if msgType == 'K' {
			p.noteBackendKey(clientConn, body)
		}

		// Filter SCRAM-SHA-256-PLUS from AuthenticationSASL messages when TLS is enabled.
		// Channel binding requires the same TLS session end-to-end, but the proxy
		// terminates client TLS and creates a separate backend TLS connection.
		if msgType == 'R' && len(body) >= 4 && p.tlsConfig != nil {
			authType := binary.BigEndian.Uint32(body[:4])
			if authType == 10 { // AuthenticationSASL
				mechanisms := parseSASLMechanisms(body[4:])
				slog.Debug("filtering SCRAM mechanisms", "original", mechanisms)

				filtered := filterSCRAMPLUS(mechanisms)
				if len(filtered) != len(mechanisms) {
					slog.Debug("removed SCRAM-SHA-256-PLUS due to TLS termination", "filtered", filtered)
					filteredPLUS = true

					// Rebuild the AuthenticationSASL message with filtered mechanisms
					body = rebuildAuthenticationSASL(filtered)
					msgLen = uint32(len(body) + 4) //nolint:gosec // G115: the filtered list is shorter than the server message, whose length was a uint32

					// Update header with new length
					header[0] = 'R'
					binary.BigEndian.PutUint32(header[1:5], msgLen)
				}
			}
		}

		// Reject MD5 authentication when not explicitly permitted (IPT-018).
		// MD5 has been deprecated since PostgreSQL 10 — clients should use SCRAM.
		if msgType == 'R' && len(body) >= 4 && !p.allowMD5Auth {
			authType := binary.BigEndian.Uint32(body[:4])
			if authType == 5 { // AuthenticationMD5Password
				slog.Warn("rejecting MD5 authentication request from backend — set ALLOW_MD5_AUTH=true to permit it")
				errResp := createAuthErrorResponse("MD5 authentication not permitted", "Upgrade the database connection to SCRAM-SHA-256 or enable ALLOW_MD5_AUTH=true")
				writeBestEffort(clientConn, errResp)
				return "", fmt.Errorf("MD5 authentication rejected (ALLOW_MD5_AUTH not set)")
			}
		}

		// Forward to client
		if _, err := clientConn.Write(header); err != nil {
			return "", fmt.Errorf("failed to forward header to client: %w", err)
		}
		if _, err := clientConn.Write(body); err != nil {
			return "", fmt.Errorf("failed to forward body to client: %w", err)
		}

		// Check for terminal conditions
		if msgType == 'Z' { // ReadyForQuery
			return clientDatabase, nil
		}
		if msgType == 'E' { // ErrorResponse
			// Parse and log the actual error from backend
			errMsg := parseErrorFields(body)
			slog.Error("backend error during startup", "error", errMsg)
			return "", fmt.Errorf("backend error: %s", errMsg)
		}

		// If server needs client response (auth messages), proxy it
		if needsClientResponse(msgType, body) {
			// Read client response
			if _, err := io.ReadFull(clientConn, header); err != nil {
				return "", err
			}
			clientMsgType := header[0]
			clientMsgLen := binary.BigEndian.Uint32(header[1:5])
			if clientMsgLen < 4 || clientMsgLen > p.msgSizeLimit() {
				return "", fmt.Errorf("invalid client message size: %d", clientMsgLen)
			}
			clientBody := make([]byte, clientMsgLen-4)
			if len(clientBody) > 0 {
				if _, err := io.ReadFull(clientConn, clientBody); err != nil {
					return "", err
				}
			}

			slog.Debug("client auth message", "type", string(clientMsgType), "len", clientMsgLen)

			// If this is a SASL message and we filtered SCRAM-SHA-256-PLUS,
			// we need to rewrite channel binding attributes to prevent errors.
			// Only then: a backend that never offered PLUS expects the
			// client's "y" flag, and the client's proof covers c=eSws, so a
			// rewrite there breaks every login with channel_binding=prefer.
			if clientMsgType == 'p' && filteredPLUS {
				// Detect message type by checking if it has a mechanism (initial response)
				// SASLInitialResponse: mechanism\0 + data_len(4) + data
				// SASLResponse: just data (no mechanism, no prefix)
				hasMechanism := false
				for i, b := range clientBody {
					if b == 0 {
						// Found null terminator, this is likely SASLInitialResponse
						hasMechanism = i < len(clientBody)-5 // Must have room for data_len
						break
					}
					if i > 50 {
						// Mechanisms are short (e.g., "SCRAM-SHA-256" = 14 bytes)
						// If no null terminator in first 50 bytes, it's a SASLResponse
						break
					}
				}

				if hasMechanism {
					// SASLInitialResponse: rewrite gs2-header (y,, -> n,,)
					clientBody = rewriteSASLInitialResponse(clientBody)
				} else {
					// SASLResponse: rewrite channel binding attribute (c=eSws -> c=biws)
					clientBody = rewriteSASLResponse(clientBody)
				}
			}

			// Forward to server
			if _, err := serverConn.Write(header); err != nil {
				return "", fmt.Errorf("failed to forward client header to server: %w", err)
			}
			if _, err := serverConn.Write(clientBody); err != nil {
				return "", fmt.Errorf("failed to forward client body to server: %w", err)
			}
		}
	}
}

// authenticateClient handles JWT authentication before connecting to the backend.
// It reads the client's startup message, requests a password (JWT token), validates it,
// and returns the session along with the startup data for later forwarding.
func (p *Proxy) authenticateClient(clientConn net.Conn) (AuthSession, []byte, []byte, error) {
	ctx := context.Background()

	// Read startup message length
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, lenBuf); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read startup length: %w", err)
	}
	startupLen := binary.BigEndian.Uint32(lenBuf)
	if startupLen < minStartupMessageLen || startupLen > maxStartupPacketLen {
		return nil, nil, nil, fmt.Errorf("invalid startup message size: %d", startupLen)
	}

	// Read rest of startup message
	startupBody := make([]byte, startupLen-4)
	if _, err := io.ReadFull(clientConn, startupBody); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read startup body: %w", err)
	}

	// Check if this is an SSL request (protocol version 80877103)
	protocolVersion := binary.BigEndian.Uint32(startupBody[:4])
	if protocolVersion == sslRequestCode {
		// SSL request - deny it
		slog.Debug("SSL request received during auth, denying")
		writeBestEffort(clientConn, []byte{'N'})

		// Now read the real startup message
		if _, err := io.ReadFull(clientConn, lenBuf); err != nil {
			return nil, nil, nil, fmt.Errorf("failed to read startup length after SSL: %w", err)
		}
		startupLen = binary.BigEndian.Uint32(lenBuf)
		if startupLen < minStartupMessageLen || startupLen > maxStartupPacketLen {
			return nil, nil, nil, fmt.Errorf("invalid startup message size: %d", startupLen)
		}
		startupBody = make([]byte, startupLen-4)
		if _, err := io.ReadFull(clientConn, startupBody); err != nil {
			return nil, nil, nil, fmt.Errorf("failed to read startup body after SSL: %w", err)
		}
	}

	// Parse startup params
	params := parseStartupParams(startupBody)
	slog.Debug("client startup for auth",
		"user", params.User,
		"database", params.Database,
		"application", params.Application,
	)

	// The token is a bearer credential: never ask for it over plaintext.
	if !p.jwtTransportAllowed(clientConn) {
		writeBestEffort(clientConn, createAuthErrorResponse("TLS is required for JWT authentication",
			"Connect with sslmode=verify-full; the proxy will not accept a token over an unencrypted connection."))
		return nil, nil, nil, fmt.Errorf("refused JWT login over a non-TLS connection")
	}

	// Send AuthenticationCleartextPassword request
	// Type 'R' (Authentication), Length 8, Auth type 3 (cleartext password)
	authReq := make([]byte, 9)
	authReq[0] = 'R'
	binary.BigEndian.PutUint32(authReq[1:5], 8)
	binary.BigEndian.PutUint32(authReq[5:9], 3) // Cleartext password
	if _, err := clientConn.Write(authReq); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to send auth request: %w", err)
	}

	// Read password message from client
	header := make([]byte, 5)
	if _, err := io.ReadFull(clientConn, header); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read password header: %w", err)
	}

	msgType := header[0]
	if msgType != 'p' { // PasswordMessage
		writeBestEffort(clientConn, createAuthErrorResponse("Authentication failed", "Expected password message"))
		return nil, nil, nil, fmt.Errorf("expected password message, got %c", msgType)
	}

	msgLen := binary.BigEndian.Uint32(header[1:5])
	if msgLen < 4 || msgLen > maxPreAuthPasswordLen {
		return nil, nil, nil, fmt.Errorf("invalid password message size: %d", msgLen)
	}

	passwordBody := make([]byte, msgLen-4)
	if _, err := io.ReadFull(clientConn, passwordBody); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read password body: %w", err)
	}

	// Password is null-terminated
	token := strings.TrimSuffix(string(passwordBody), "\x00")

	// Validate JWT token
	session, err := p.authenticator.ValidateToken(ctx, token)
	if err != nil {
		slog.Warn("JWT validation failed", "user", params.User, "error", err)
		writeBestEffort(clientConn, createAuthErrorResponse("Authentication failed", "Invalid or expired token"))
		return nil, nil, nil, fmt.Errorf("token validation failed: %w", err)
	}
	if _, err := p.resolvePGRole(session); err != nil {
		writeBestEffort(clientConn, createAuthErrorResponse("Authentication failed", "Your token does not grant an allowed database role"))
		return nil, nil, nil, err
	}

	// Send AuthenticationOk to client
	authOk := make([]byte, 9)
	authOk[0] = 'R'
	binary.BigEndian.PutUint32(authOk[1:5], 8)
	binary.BigEndian.PutUint32(authOk[5:9], 0) // AuthenticationOk
	if _, err := clientConn.Write(authOk); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to send auth ok: %w", err)
	}

	return session, startupBody, lenBuf, nil
}

// proxyStartupPhaseWithAuth handles startup after JWT authentication.
// It forwards the pre-parsed startup message to the backend and handles backend auth
// using the credentials from the proxy configuration (BACKEND_USER/BACKEND_PASSWORD).
// The client's username is replaced with the backend service account credentials,
// and the JWT user's email is injected into application_name for audit visibility.
// Returns the actual database that will be used (backend database if specified, otherwise client's database).
func (p *Proxy) proxyStartupPhaseWithAuth(clientConn, serverConn net.Conn, startupBody []byte, authSession AuthSession) (string, error) {
	// Parse original client params to get their requested database
	originalParams := parseStartupParams(startupBody)
	if originalParams.ProtocolVersion == 0 {
		return "", fmt.Errorf("failed to parse startup parameters: invalid or malformed message")
	}
	clientDatabase := originalParams.Database
	if clientDatabase == "" {
		clientDatabase = "postgres"
	}
	pgRole, err := p.resolvePGRole(authSession)
	if err != nil {
		return "", err
	}
	auditUser := authSession.GetEmail()
	if auditUser == "" {
		auditUser = authSession.GetUser()
	}

	// Validate database name to prevent injection attacks
	// PostgreSQL database names must be valid identifiers (alphanumeric, underscore, max 63 chars)
	if !isValidDatabaseName(clientDatabase) {
		return "", fmt.Errorf("invalid database name: %s", clientDatabase)
	}

	// For JWT auth with multi-database support:
	// - Replace username/password with service account (backend credentials)
	// - PRESERVE client's database choice (multi-database access)
	// - Inject JWT user email for audit trail
	//
	// Note: p.backendDatabase from the URL is ignored here - it's just the database
	// the proxy uses for its own metadata connection, not what JWT clients should be forced to use.
	// If you want to enforce a single database for all JWT users, set an explicit config option.

	actualDatabase := clientDatabase

	// Validate database access if allowlist is configured
	if len(p.allowedDatabases) > 0 {
		allowed := false
		for _, db := range p.allowedDatabases {
			if db == clientDatabase {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", fmt.Errorf("access denied: database %s not in allowed list", clientDatabase)
		}
		slog.Debug("JWT auth: database access validated",
			"client_database", clientDatabase,
			"allowed_databases", p.allowedDatabases,
		)
	}

	slog.Debug("JWT auth: preserving client's database choice",
		"client_database", clientDatabase,
		"backend_url_database", p.backendDatabase,
	)

	// Replace credentials and forward the database that was checked above.
	// It must be explicit: an omitted database would make Postgres connect
	// to the database named after the service account instead.
	modifiedStartup := replaceStartupCredentials(startupBody, p.backendUser, actualDatabase, auditUser, p.maskingEnabled())

	// Log startup params
	logStartupParams(modifiedStartup)

	// Build new length prefix for modified startup message
	newLen := make([]byte, 4)
	binary.BigEndian.PutUint32(newLen, uint32(len(modifiedStartup)+4)) //nolint:gosec // G115: a client startup packet (capped at maxStartupPacketLen) plus configured credentials

	// Forward modified startup to server
	if _, err := serverConn.Write(newLen); err != nil {
		return "", fmt.Errorf("failed to forward startup length: %w", err)
	}
	if _, err := serverConn.Write(modifiedStartup); err != nil {
		return "", fmt.Errorf("failed to forward modified startup: %w", err)
	}

	// Now proxy raw messages until ReadyForQuery
	// We don't forward auth requests to the client since we already authenticated
	header := make([]byte, 5)
	for {
		// Read server message
		if _, err := io.ReadFull(serverConn, header); err != nil {
			return "", err
		}

		msgType := header[0]
		msgLen := binary.BigEndian.Uint32(header[1:5])
		if msgLen < 4 || msgLen > p.msgSizeLimit() {
			return "", fmt.Errorf("invalid server message size: %d", msgLen)
		}
		body := make([]byte, msgLen-4)
		if len(body) > 0 {
			if _, err := io.ReadFull(serverConn, body); err != nil {
				return "", err
			}
		}

		logServerRawMessage(msgType, body)

		// Handle auth messages differently - don't forward to client
		if msgType == 'R' {
			if len(body) < 4 {
				return "", fmt.Errorf("malformed authentication message from backend")
			}
			authType := binary.BigEndian.Uint32(body[:4])
			if authType == 0 {
				// AuthenticationOk from backend - skip, we already sent this to client
				slog.Debug("backend auth ok, skipping forward to client")
				continue
			}

			// Backend is requesting authentication - we need to respond with configured credentials
			if err := p.answerBackendAuth(serverConn, p.backendTLSConfig, p.backendUser, p.backendPassword, body, "backend"); err != nil {
				return "", err
			}
			continue
		}

		// The backend's startup error names the service account and whether
		// the database exists: the client gets a generic error and a reference.
		if msgType == 'E' {
			errID := newErrorID()
			slog.Error("backend error during startup with JWT auth", "error", parseErrorFields(body), "error_id", errID)
			writeBestEffort(clientConn, createStartupFailedResponse(errID))
			return "", fmt.Errorf("backend error during startup (error_id %s)", errID)
		}

		// Assume the per-user role before the client gets its first ReadyForQuery.
		if msgType == 'Z' && pgRole != "" {
			if err := p.applySessionRole(serverConn, pgRole, clientConn); err != nil {
				writeBestEffort(clientConn, createAuthErrorResponse("Authentication failed", "Could not assume the database role for your identity"))
				return "", err
			}
		}

		if msgType == 'K' {
			p.noteBackendKey(clientConn, body)
		}
		// Forward non-auth messages to client
		if _, err := clientConn.Write(header); err != nil {
			return "", fmt.Errorf("failed to forward header to client: %w", err)
		}
		if _, err := clientConn.Write(body); err != nil {
			return "", fmt.Errorf("failed to forward body to client: %w", err)
		}

		// Check for terminal conditions
		if msgType == 'Z' { // ReadyForQuery
			slog.Info("JWT auth startup complete, returning database",
				"actual_database", actualDatabase,
				"client_requested", clientDatabase,
			)

			// Store connection context for audit trail (use JWT email as username)
			clientIP := extractIPFromAddr(clientConn.RemoteAddr().String())
			p.connContexts.Store(clientConn, &connContext{
				database:      actualDatabase,
				username:      auditUser, // JWT user email for audit
				clientIP:      clientIP,
				pgRole:        pgRole,
				analysisRole:  pgRole,
				expiresAt:     p.sessionDeadline(authSession),
				sessionParams: sessionParams(parseStartupParams(modifiedStartup).Options, false),
			})

			return actualDatabase, nil
		}
		if msgType == 'E' { // ErrorResponse
			// Parse and log the actual error from backend
			errMsg := parseErrorFields(body)
			slog.Error("backend error during startup with JWT auth", "error", errMsg)
			return "", fmt.Errorf("backend error: %s", errMsg)
		}
	}
}

// parseSASLMechanisms parses the list of SASL mechanisms from AuthenticationSASL message body.
// Format: mechanism1\0mechanism2\0...\0\0
func parseSASLMechanisms(data []byte) []string {
	var mechanisms []string
	for len(data) > 0 {
		end := 0
		for end < len(data) && data[end] != 0 {
			end++
		}
		if end == 0 {
			break // Empty string means end of list
		}
		mechanisms = append(mechanisms, string(data[:end]))
		data = data[end+1:]
	}
	return mechanisms
}

// filterSCRAMPLUS removes SCRAM-SHA-256-PLUS from the list of SASL mechanisms.
// This is necessary when the proxy terminates TLS because SCRAM-SHA-256-PLUS uses
// channel binding which ties authentication to the TLS session. Since the proxy
// creates separate TLS sessions to client and backend, channel binding will fail.
func filterSCRAMPLUS(mechanisms []string) []string {
	filtered := make([]string, 0, len(mechanisms))
	for _, m := range mechanisms {
		if m != "SCRAM-SHA-256-PLUS" {
			filtered = append(filtered, m)
		}
	}
	return filtered
}

// rebuildAuthenticationSASL rebuilds an AuthenticationSASL message with filtered mechanisms.
// Format: [authType:4][mechanism1\0mechanism2\0...\0\0]
func rebuildAuthenticationSASL(mechanisms []string) []byte {
	// Calculate size: 4 bytes for auth type + mechanisms + null terminators + final null
	size := 4
	for _, m := range mechanisms {
		size += len(m) + 1 // mechanism + null terminator
	}
	size++ // Final null terminator

	body := make([]byte, size)
	binary.BigEndian.PutUint32(body[0:4], 10) // AuthenticationSASL = 10

	offset := 4
	for _, m := range mechanisms {
		copy(body[offset:], m)
		offset += len(m)
		body[offset] = 0 // null terminator
		offset++
	}
	body[offset] = 0 // Final null terminator

	return body
}

// rewriteSASLInitialResponse rewrites the client's SASL initial response to disable channel binding.
// When we filter SCRAM-SHA-256-PLUS from the server's mechanism list, the client will send "y,,"
// (I support channel binding but server doesn't). However, the backend DOES support it, causing
// a channel binding negotiation error. We rewrite "y,," to "n,," (no channel binding support).
//
// SASLInitialResponse format: [mechanism\0][int32 data_len][data]
// The data contains client-first-message starting with gs2-header ("n,," or "y,," or "p=...")
func rewriteSASLInitialResponse(body []byte) []byte {
	// Find the mechanism (null-terminated string)
	mechEnd := 0
	for mechEnd < len(body) && body[mechEnd] != 0 {
		mechEnd++
	}
	if mechEnd >= len(body) {
		return body // Malformed, return as-is
	}

	// Skip mechanism name and null terminator
	dataLenStart := mechEnd + 1
	if dataLenStart+4 > len(body) {
		return body // Too short
	}

	// Read data length
	dataLen := binary.BigEndian.Uint32(body[dataLenStart : dataLenStart+4])
	dataStart := dataLenStart + 4
	if dataStart+int(dataLen) > len(body) {
		return body // Invalid length
	}

	// Extract the SASL data
	data := body[dataStart : dataStart+int(dataLen)]

	// Check if it starts with "y,," (client supports channel binding but server doesn't)
	if len(data) >= 3 && data[0] == 'y' && data[1] == ',' && data[2] == ',' {
		slog.Debug("rewriting SASL gs2-header from 'y,,' to 'n,,'")
		// Create new body with "n,," instead of "y,,"
		newBody := make([]byte, len(body))
		copy(newBody, body)
		newBody[dataStart] = 'n' // Change 'y' to 'n'
		return newBody
	}

	return body
}

// rewriteSASLResponse rewrites the client's SASL response to fix channel binding attribute.
// When we rewrite the initial response from "y,," to "n,,", we must also rewrite the
// channel binding data in the final message from c=eSws (base64 of "y,,") to c=biws (base64 of "n,,").
//
// SASLResponse format: [data] containing client-final-message
// client-final-message format: c=<base64(gs2-header)>,r=<nonce>,p=<proof>
func rewriteSASLResponse(body []byte) []byte {
	// Parse the client-final-message to find the channel binding attribute
	msg := string(body)

	// Look for c=eSws (base64 of "y,,") and replace with c=biws (base64 of "n,,")
	// eSws = base64("y,,")
	// biws = base64("n,,")
	if strings.Contains(msg, "c=eSws") {
		slog.Debug("rewriting SASL channel binding from c=eSws to c=biws")
		newMsg := strings.Replace(msg, "c=eSws", "c=biws", 1)
		return []byte(newMsg)
	}

	return body
}

// performSCRAMAuth performs SCRAM-SHA-256 authentication with the backend.
func (p *Proxy) performSCRAMAuth(serverConn net.Conn, user, password string) error {
	// Generate client nonce
	clientNonce := generateNonce()

	// Build client-first-message-bare: n=<user>,r=<nonce>
	// We use "n,," as gs2-header (no channel binding, no authorization identity)
	clientFirstMessageBare := fmt.Sprintf("n=%s,r=%s", saslPrepUsername(user), clientNonce)
	clientFirstMessage := "n,," + clientFirstMessageBare

	// Send SASLInitialResponse
	if err := p.sendSASLInitialResponse(serverConn, "SCRAM-SHA-256", []byte(clientFirstMessage)); err != nil {
		return fmt.Errorf("failed to send SASL initial response: %w", err)
	}

	// Read AuthenticationSASLContinue (auth type 11) or ErrorResponse
	header := make([]byte, 5)
	if _, err := io.ReadFull(serverConn, header); err != nil {
		return fmt.Errorf("failed to read SASL continue: %w", err)
	}

	// Check if backend sent an error response
	if header[0] == 'E' {
		errBody, err := p.readBackendBody(serverConn, header)
		if err != nil {
			return fmt.Errorf("backend auth failed (error reading details): %w", err)
		}

		// Parse error fields from ErrorResponse
		errMsg := parseErrorFields(errBody)
		return fmt.Errorf("backend authentication failed: %s", errMsg)
	}

	if header[0] != 'R' {
		return fmt.Errorf("expected Authentication message, got %c", header[0])
	}

	body, err := p.readBackendBody(serverConn, header)
	if err != nil {
		return fmt.Errorf("failed to read SASL continue body: %w", err)
	}
	if len(body) < 4 {
		return fmt.Errorf("malformed SASL continue message")
	}

	authType := binary.BigEndian.Uint32(body[:4])
	if authType != 11 { // AuthenticationSASLContinue
		return fmt.Errorf("expected AuthenticationSASLContinue (11), got %d", authType)
	}

	// Parse server-first-message
	serverFirstMessage := string(body[4:])
	slog.Debug("SCRAM server-first-message", "msg", serverFirstMessage)

	serverNonce, salt, iterCount, err := parseServerFirstMessage(serverFirstMessage)
	if err != nil {
		return fmt.Errorf("failed to parse server-first-message: %w", err)
	}

	// Verify server nonce starts with client nonce
	if !strings.HasPrefix(serverNonce, clientNonce) {
		return fmt.Errorf("server nonce doesn't start with client nonce")
	}

	// Calculate client proof
	saltedPassword := pbkdf2.Key([]byte(password), salt, iterCount, 32, sha256.New)
	clientKey := hmacSHA256(saltedPassword, []byte("Client Key"))
	storedKey := sha256Sum(clientKey)

	// channel-binding = "c=" base64(gs2-header)
	channelBinding := "c=" + base64.StdEncoding.EncodeToString([]byte("n,,"))
	// client-final-message-without-proof = channel-binding "," nonce
	clientFinalMessageWithoutProof := fmt.Sprintf("%s,r=%s", channelBinding, serverNonce)

	// AuthMessage = client-first-message-bare + "," + server-first-message + "," + client-final-message-without-proof
	authMessage := clientFirstMessageBare + "," + serverFirstMessage + "," + clientFinalMessageWithoutProof

	clientSignature := hmacSHA256(storedKey, []byte(authMessage))
	clientProof := xorBytes(clientKey, clientSignature)

	// Build client-final-message
	clientFinalMessage := clientFinalMessageWithoutProof + ",p=" + base64.StdEncoding.EncodeToString(clientProof)

	// Send SASLResponse
	if err = p.sendSASLResponse(serverConn, []byte(clientFinalMessage)); err != nil {
		return fmt.Errorf("failed to send SASL response: %w", err)
	}

	// Read AuthenticationSASLFinal (auth type 12) or ErrorResponse
	if _, err = io.ReadFull(serverConn, header); err != nil {
		return fmt.Errorf("failed to read SASL final: %w", err)
	}

	// Check if backend sent an error response
	if header[0] == 'E' {
		errBody, rerr := p.readBackendBody(serverConn, header)
		if rerr != nil {
			return fmt.Errorf("SCRAM authentication failed (error reading details): %w", rerr)
		}

		// Parse error fields from ErrorResponse
		errMsg := parseErrorFields(errBody)
		return fmt.Errorf("SCRAM authentication failed: %s", errMsg)
	}

	if header[0] != 'R' {
		return fmt.Errorf("expected Authentication message, got %c", header[0])
	}

	body, err = p.readBackendBody(serverConn, header)
	if err != nil {
		return fmt.Errorf("failed to read SASL final body: %w", err)
	}
	if len(body) < 4 {
		return fmt.Errorf("malformed SASL final message")
	}

	authType = binary.BigEndian.Uint32(body[:4])
	if authType != 12 { // AuthenticationSASLFinal
		// AuthenticationOk without SASLFinal skips the server signature, i.e.
		// mutual authentication: a server that does this has not proved it
		// knows the password, so it is not accepted.
		return fmt.Errorf("expected AuthenticationSASLFinal (12), got %d", authType)
	}

	// Parse server-final-message and verify server signature
	serverFinalMessage := string(body[4:])
	slog.Debug("SCRAM server-final-message", "msg", serverFinalMessage)

	serverSignatureB64, err := parseServerFinalMessage(serverFinalMessage)
	if err != nil {
		return fmt.Errorf("failed to parse server-final-message: %w", err)
	}

	// Verify server signature
	serverKey := hmacSHA256(saltedPassword, []byte("Server Key"))
	expectedServerSignature := hmacSHA256(serverKey, []byte(authMessage))
	expectedServerSignatureB64 := base64.StdEncoding.EncodeToString(expectedServerSignature)

	if !hmac.Equal([]byte(serverSignatureB64), []byte(expectedServerSignatureB64)) {
		return fmt.Errorf("server signature mismatch")
	}

	slog.Debug("SCRAM-SHA-256 authentication successful")
	return nil
}

// sendSASLInitialResponse sends a SASLInitialResponse message.
func (p *Proxy) sendSASLInitialResponse(conn net.Conn, mechanism string, data []byte) error {
	// Message format: 'p' + len + mechanism\0 + data_len + data
	msgLen := 4 + len(mechanism) + 1 + 4 + len(data)
	buf := make([]byte, 1+4+len(mechanism)+1+4+len(data))
	buf[0] = 'p'
	binary.BigEndian.PutUint32(buf[1:5], uint32(msgLen)) //nolint:gosec // G115: SCRAM messages and configured passwords are far below 4 GiB
	copy(buf[5:], mechanism)
	buf[5+len(mechanism)] = 0
	binary.BigEndian.PutUint32(buf[6+len(mechanism):], uint32(len(data))) //nolint:gosec // G115: a SCRAM client-first message, far below 4 GiB
	copy(buf[10+len(mechanism):], data)

	_, err := conn.Write(buf)
	return err
}

// sendSASLResponse sends a SASLResponse message.
func (p *Proxy) sendSASLResponse(conn net.Conn, data []byte) error {
	// Message format: 'p' + len + data
	msgLen := 4 + len(data)
	buf := make([]byte, 1+4+len(data))
	buf[0] = 'p'
	binary.BigEndian.PutUint32(buf[1:5], uint32(msgLen)) //nolint:gosec // G115: SCRAM messages and configured passwords are far below 4 GiB
	copy(buf[5:], data)

	_, err := conn.Write(buf)
	return err
}

// parseServerFirstMessage parses the server-first-message from SCRAM.
// Format: r=<nonce>,s=<salt>,i=<iteration-count>
func parseServerFirstMessage(msg string) (nonce string, salt []byte, iterCount int, err error) {
	parts := strings.Split(msg, ",")
	for _, part := range parts {
		if len(part) < 2 {
			continue
		}
		switch part[0] {
		case 'r':
			nonce = part[2:]
		case 's':
			salt, err = base64.StdEncoding.DecodeString(part[2:])
			if err != nil {
				return "", nil, 0, fmt.Errorf("invalid salt: %w", err)
			}
		case 'i':
			_, err = fmt.Sscanf(part[2:], "%d", &iterCount)
			if err != nil {
				return "", nil, 0, fmt.Errorf("invalid iteration count: %w", err)
			}
		}
	}
	if nonce == "" || salt == nil || iterCount == 0 {
		return "", nil, 0, fmt.Errorf("incomplete server-first-message")
	}
	if iterCount < 1 || iterCount > maxSCRAMIterations {
		return "", nil, 0, fmt.Errorf("SCRAM iteration count %d out of range", iterCount)
	}
	return nonce, salt, iterCount, nil
}

// parseServerFinalMessage parses the server-final-message from SCRAM.
// Format: v=<server-signature>
func parseServerFinalMessage(msg string) (string, error) {
	if strings.HasPrefix(msg, "e=") {
		return "", fmt.Errorf("server error: %s", msg[2:])
	}
	if !strings.HasPrefix(msg, "v=") {
		return "", fmt.Errorf("invalid server-final-message format")
	}
	return msg[2:], nil
}

// generateNonce generates a random nonce for SCRAM.
func generateNonce() string {
	// RFC 5802 requires an unpredictable nonce. Standard base64 never contains ','.
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error()) // never happens on supported platforms
	}
	return base64.StdEncoding.EncodeToString(b)
}

// Limits on what an unauthenticated client can make the proxy allocate.
// 10000 is PostgreSQL's own MAX_STARTUP_PACKET_LENGTH; the password message
// carries a JWT, which is a few KiB.
const (
	maxStartupPacketLen   = 10000
	maxPreAuthPasswordLen = 64 * 1024
)

// maxSCRAMIterations bounds the PBKDF2 work a backend can make the proxy do.
// Postgres uses 4096 by default (scram_iterations).
const maxSCRAMIterations = 1 << 20

// readBackendBody reads the body of a backend message whose 5-byte header has
// already been read, rejecting lengths a well-behaved server never sends.
func (p *Proxy) readBackendBody(conn net.Conn, header []byte) ([]byte, error) {
	msgLen := binary.BigEndian.Uint32(header[1:5])
	if msgLen < 4 || msgLen > p.msgSizeLimit() {
		return nil, fmt.Errorf("invalid backend message size: %d", msgLen)
	}
	body := make([]byte, msgLen-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

// saslPrepUsername performs minimal SASLprep on username.
// Full SASLprep is complex; we just handle basic escaping.
func saslPrepUsername(username string) string {
	// Escape '=' and ',' characters
	username = strings.ReplaceAll(username, "=", "=3D")
	username = strings.ReplaceAll(username, ",", "=2C")
	return username
}

// hmacSHA256 computes HMAC-SHA-256.
func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// sha256Sum computes SHA-256 hash.
func sha256Sum(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

// xorBytes XORs two byte slices.
func xorBytes(a, b []byte) []byte {
	result := make([]byte, len(a))
	for i := range a {
		result[i] = a[i] ^ b[i]
	}
	return result
}

// proxyQueryPhase uses pgproto3 for proper message parsing during query phase.
// This allows for query interception, analysis, and blocking.
// database is the client's connected database for proper metadata lookup.
func (p *Proxy) proxyQueryPhase(clientConn, serverConn net.Conn, database string) string {
	client := pgproto3.NewBackend(clientConn, clientConn)
	// Without a limit pgproto3 allocates whatever length the client declares,
	// before any body bytes arrive (a 5-byte header could force a 2 GiB allocation).
	client.SetMaxBodyLen(int(p.msgSizeLimit()))
	server := pgproto3.NewFrontend(serverConn, serverConn)

	// Retrieve connection context for audit trail
	var clientIP, username, analysisRole string
	if connCtx, ok := p.loadConnContext(clientConn); ok {
		clientIP = connCtx.clientIP
		username = connCtx.username
		analysisRole = connCtx.analysisRole
		// Use database from context if different (shouldn't be, but be defensive)
		if connCtx.database != database {
			slog.Warn("database mismatch between startup and query phase",
				"startup_db", connCtx.database,
				"query_db", database)
		}
	} else {
		// Fallback if context not found
		clientIP = extractIPFromAddr(clientConn.RemoteAddr().String())
		username = ""
		slog.Debug("connection context not found, using fallback", "client", clientIP)
	}

	// Channel for serializing writes to clientConn (prevents race condition)
	// Buffer allows senders to not block on typical message bursts
	clientWrites := make(chan []byte, 64)
	done := make(chan struct{}) // Signal to stop all goroutines
	var closeOnce sync.Once
	var closeReason string
	closeDone := func(reason string) {
		closeOnce.Do(func() {
			closeReason = reason
			close(done)
		})
	}
	var wg sync.WaitGroup

	// Metrics tracking for query execution
	type queryExecution struct {
		fingerprint  string
		queryText    string
		clientStart  time.Time
		backendSent  time.Time
		llmLatencyMs *int
		username     string
	}
	var currentQuery *queryExecution
	var currentQueryMu sync.Mutex

	// Client writer goroutine - sole owner of clientConn writes
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recoverSession("client writer", closeDone)
		runClientWriter(clientConn, clientWrites, done, closeDone)
	}()
	p.startSessionExpiry(clientConn, clientWrites, done, closeDone, &wg)

	// Backend transaction status from its last ReadyForQuery. Replies the proxy
	// synthesises (for a blocked query) must report the real status, not 'I'.
	var txStatus atomic.Uint32
	txStatus.Store('I')
	// Keeps refusals in order with the backend's replies to pipelined messages.
	var order replyOrder
	// Follows which statement changes the backend carried out.
	ledger := newStmtLedger()

	// Server -> Client (forwarding via channel and metrics tracking)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recoverSession("server reader", closeDone)
		for {
			msg, err := server.Receive()
			if err != nil {
				if !isCleanClose(err) {
					slog.Debug("error receiving from server", "error", err)
				}
				if isCleanClose(err) {
					closeDone("server closed connection")
				} else {
					closeDone("server read error: " + err.Error())
				}
				return
			}

			// Track backend latency on first substantive response
			currentQueryMu.Lock()
			if currentQuery != nil && !currentQuery.backendSent.IsZero() {
				switch msg.(type) {
				case *pgproto3.RowDescription, *pgproto3.CommandComplete, *pgproto3.EmptyQueryResponse, *pgproto3.ErrorResponse:
					// First response from backend - calculate metrics and report
					backendLatencyMs := int(time.Since(currentQuery.backendSent).Milliseconds())
					totalLatencyMs := int(time.Since(currentQuery.clientStart).Milliseconds())

					// Report metrics asynchronously
					if p.metricsReporter != nil {
						qe, backend, total := currentQuery, backendLatencyMs, totalLatencyMs
						status := reporter.QueryStatusSuccess
						if _, isError := msg.(*pgproto3.ErrorResponse); isError {
							status = reporter.QueryStatusError
						}
						p.audit.submit(func(ctx context.Context) {

							metrics := &reporter.QueryMetrics{
								Timestamp:      qe.clientStart,
								Fingerprint:    qe.fingerprint,
								QueryText:      qe.queryText,
								Database:       database,
								ClientIP:       clientIP,
								Username:       qe.username,
								LLMLatencyMs:   qe.llmLatencyMs,
								BackendLatency: &backend,
								TotalLatencyMs: total,
								QueryStatus:    status,
							}

							if err := p.metricsReporter.ReportMetrics(ctx, metrics); err != nil {
								slog.Error("failed to report metrics", "error", err)
							}
						})
					}

					// Clear current query after reporting
					currentQuery = nil
				}
			}
			currentQueryMu.Unlock()

			if rfq, ok := msg.(*pgproto3.ReadyForQuery); ok {
				txStatus.Store(uint32(rfq.TxStatus))
			}
			ledger.observe(msg)
			logServerMessage(msg)
			before, drop := order.beforeBackendMessage(msg)
			if before != nil {
				if !sendToClient(clientWrites, done, before) {
					return
				}
			}
			if drop {
				continue
			}
			if encoded, err := msg.Encode(nil); err == nil {
				select {
				case clientWrites <- encoded:
				case <-done:
					return
				}
			}
		}
	}()

	// Client -> Server (with query analysis and blocking)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recoverSession("client reader", closeDone)
		// After a refused Parse or Bind, the client's following messages
		// belong to the refused batch. They are discarded until Sync, as
		// Postgres itself does after an error; forwarding them would run a
		// previously prepared unnamed statement with the new parameters.
		skipUntilSync := false
		// The statements on the backend, by name ("" is the unnamed
		// statement), so a Bind is analysed as the statement it runs and an
		// SQL EXECUTE as the statement's query with its values. Kept only
		// when queries are analysed; see stmtLedger for how it stays true to
		// the backend.
		tracking := p.analyzer != nil
		prepared := newPreparedSet()
		writeServer := func(b []byte) bool {
			if _, err := serverConn.Write(b); err != nil {
				if err != io.EOF {
					slog.Error("error writing to server", "error", err)
				}
				closeDone("server write error: " + err.Error())
				return false
			}
			return true
		}
		// refuse answers msg with errResp, in its place among the backend's
		// replies (see replyOrder).
		refuse := func(msg pgproto3.FrontendMessage, errResp []byte) bool {
			switch msg.(type) {
			case *pgproto3.Query, *pgproto3.FunctionCall:
				order.expect(errResp)
				ledger.enter(ledgerEnd, "", nil)
				return writeServer(syncMessage)
			}
			skipUntilSync = true
			return writeServer(sentinelMessages(order.refuseInBatch(errResp)))
		}
		for {
			msg, err := client.Receive()
			if err != nil {
				if !isCleanClose(err) {
					slog.Debug("error receiving from client", "error", err)
				}
				if isCleanClose(err) {
					closeDone("client closed connection")
				} else {
					closeDone("client read error: " + err.Error())
				}
				return
			}

			if skipUntilSync {
				switch msg.(type) {
				case *pgproto3.Sync:
					skipUntilSync = false // forward it: the backend answers with ReadyForQuery
				case *pgproto3.Terminate:
					// handled below
				default:
					continue
				}
			}

			// A Query's or Parse's text, parsed at most once whatever looks
			// at it below (see parsedQuery); nil for other messages.
			pq := messageQuery(msg)

			// Bring the statement records up to date before they are used.
			if !ledger.settle(statementNames(msg, pq), false, done) {
				return
			}

			if errResp := p.sessionPolicyRefusalParsed(msg, pq); errResp != nil {
				slog.Warn("refusing client message by session policy", "type", fmt.Sprintf("%T", msg))
				if !refuse(msg, errResp) {
					return
				}
				continue
			}

			var changes []preparedChange // a Query's PREPAREs and DEALLOCATEs
			if _, ok := msg.(*pgproto3.Query); ok && tracking {
				changes = queryChanges(pq, true)
			}
			if tracking {
				if errResp := p.statementRefusal(msg, prepared, changes); errResp != nil {
					if !refuse(msg, errResp) {
						return
					}
					continue
				}
			}

			// Check if this is a query that needs analysis
			blocked := false
			var query string
			qpq := pq // query's parsedQuery
			var reason, details, hint string
			var llmLatency *int
			var parsed *boundStatement // a Parse to analyse at Bind instead
			queryStart := time.Now()

			switch m := msg.(type) {
			case *pgproto3.Query:
				slog.Debug("client query", "database", database, "query", m.String)
				query = m.String
				analysed := pq
				if text, expanded, _ := prepared.expandParsed(pq); expanded {
					analysed = newParsedQuery(text)
				}
				approved, r, d, h, llm := p.analyzeParsed(p.cache, database, analysed, clientIP, username, analysisRole)
				llmLatency = llm
				if !approved {
					blocked = true
					reason = r
					details = d
					hint = h
				}
			case *pgproto3.Parse:
				slog.Debug("client parse", "database", database, "name", m.Name, "query", m.Query)
				query = m.Query
				if p.analyzer != nil {
					if params := pq.keyParams(); len(params) > 0 {
						// Analysed at each Bind, with the bound values.
						parsed = &boundStatement{query: query, paramOIDs: slices.Clone(m.ParameterOIDs), params: params}
						break
					}
				}
				approved, r, d, h, llm := p.analyzeParsed(p.cache, database, pq, clientIP, username, analysisRole)
				llmLatency = llm
				if !approved {
					blocked = true
					reason = r
					details = d
					hint = h
				}
			case *pgproto3.Bind:
				st := prepared.get(m.PreparedStatement)
				if st == nil || st.bound == nil {
					break
				}
				text, cacheable := boundAnalysisText(st.bound, m)
				approvals := p.cache
				if !cacheable {
					approvals = nil
				}
				approved, r, d, h, llm := p.analyzeQueryUsing(approvals, database, text, clientIP, username, analysisRole)
				llmLatency = llm
				if !approved {
					blocked = true
					query = st.bound.query // for the log and metrics; not forwarded
					qpq = newParsedQuery(query)
					reason = r
					details = d
					hint = h
				}
			case *pgproto3.Terminate:
				// Forward to server for a clean backend close, then exit
				if encoded, err := msg.Encode(nil); err == nil {
					writeBestEffort(serverConn, encoded)
				}
				closeDone("client sent Terminate")
				return
			default:
				// Log other message types
				logClientMessageType(msg)
			}

			if blocked {
				logDetails, logHint := reporter.StorableLLMText(details, hint, p.storeRawQuery)
				slog.Warn("blocking query", "fingerprint", qpq.fingerprint(), "reason", reason, "details", logDetails, "hint", logHint)
				slog.Debug("blocked query text", "query", query)

				// Report blocked query metrics
				if p.metricsReporter != nil && query != "" {
					// The fingerprint was computed above: a parsedQuery is not
					// shared with the audit goroutine.
					q, fp, llm, start := query, qpq.fingerprint(), llmLatency, queryStart
					p.audit.submit(func(ctx context.Context) {
						totalMs := int(time.Since(start).Milliseconds())
						metrics := &reporter.QueryMetrics{
							Timestamp:      start,
							Fingerprint:    fp,
							QueryText:      p.storableQuery(q, fp),
							Database:       database,
							ClientIP:       clientIP,
							Username:       username,
							LLMLatencyMs:   llm,
							TotalLatencyMs: totalMs,
							QueryStatus:    reporter.QueryStatusBlocked,
						}

						if err := p.metricsReporter.ReportMetrics(ctx, metrics); err != nil {
							slog.Error("failed to report blocked query metrics", "error", err)
						}
					})
				}

				// Send error response to client via channel (thread-safe).
				// Don't forward to server - query is blocked.
				if !refuse(msg, createErrorResponse(reason, details, hint)) {
					return
				}
				continue
			}

			// Apply masking if enabled and this is a query message
			msgToForward, maskErr := p.maskParsed(msg, qpq)
			if maskErr != nil {
				if !refuse(msg, maskingErrorResponse(maskErr)) {
					return
				}
				continue
			}

			// Track query execution for metrics (only for actual queries, not other messages)
			if query != "" && p.metricsReporter != nil {
				currentQueryMu.Lock()
				fp := qpq.fingerprint()
				currentQuery = &queryExecution{
					fingerprint:  fp,
					queryText:    p.storableQuery(query, fp),
					clientStart:  queryStart,
					backendSent:  time.Now(),
					llmLatencyMs: llmLatency,
					username:     username,
				}
				currentQueryMu.Unlock()
			}

			// Record what the message does to the statements, and enter it
			// in the ledger, before it is written.
			if tracking {
				recordStatements(msg, pq, prepared, ledger, changes, parsed)
			} else {
				ledger.enterMessage(msgToForward)
			}

			// Forward approved message to server
			if producesReadyForQuery(msgToForward) {
				order.expect(nil)
			}
			if encoded, err := msgToForward.Encode(nil); err == nil {
				if !writeServer(encoded) {
					return
				}
			}
		}
	}()

	<-done
	// Unblock any goroutines stuck in Receive() by setting immediate deadline.
	// clientWrites is deliberately never closed: other goroutines may still be
	// selecting on a send to it, and a send on a closed channel panics. Every
	// sender also selects on done, and the writer exits on done.
	noteDeadlineErr(clientConn.SetReadDeadline(time.Now()))
	noteDeadlineErr(serverConn.SetReadDeadline(time.Now()))
	// The client reader can be blocked writing to a backend that has stopped
	// reading (it is streaming results to a client that has gone): a write
	// deadline unblocks it too, or wg.Wait never returns.
	noteDeadlineErr(serverConn.SetWriteDeadline(time.Now()))
	wg.Wait() // Wait for all goroutines to finish
	return closeReason
}

// clientWriteDrainTimeout bounds how long the writer spends flushing queued
// messages to the client after the session has ended.
const clientWriteDrainTimeout = 2 * time.Second

// runClientWriter is the sole writer to clientConn. It exits when done is closed,
// after a bounded best-effort flush of anything already queued (for example the
// backend's final ErrorResponse before it closed).
func runClientWriter(clientConn net.Conn, clientWrites <-chan []byte, done <-chan struct{}, closeDone func(string)) {
	write := func(data []byte) bool {
		if _, err := clientConn.Write(data); err != nil {
			if err != io.EOF {
				slog.Error("error writing to client", "error", err)
			}
			closeDone("client write error: " + err.Error())
			return false
		}
		return true
	}
	for {
		select {
		case data := <-clientWrites:
			if !write(data) {
				return
			}
		case <-done:
			noteDeadlineErr(clientConn.SetWriteDeadline(time.Now().Add(clientWriteDrainTimeout)))
			for {
				select {
				case data := <-clientWrites:
					if !write(data) {
						return
					}
				default:
					return
				}
			}
		}
	}
}

// recoverSession is deferred at the top of every per-session goroutine. A
// panic there would otherwise kill the whole process and every other
// session with it; instead it is logged with its stack and, when closeDone is
// given, only this session is ended.
func recoverSession(goroutine string, closeDone func(string)) {
	r := recover()
	if r == nil {
		return
	}
	slog.Error("panic in session goroutine", "goroutine", goroutine, "panic", r, "stack", string(debug.Stack()))
	if closeDone != nil {
		closeDone("internal error: panic in " + goroutine)
	}
}

// sendToClient queues data for the client writer. It returns false if the
// session has ended. It never panics: clientWrites is never closed.
func sendToClient(clientWrites chan<- []byte, done <-chan struct{}, data []byte) bool {
	select {
	case clientWrites <- data:
		return true
	case <-done:
		return false
	}
}

// proxyQueryPhaseShunt handles the query phase in shunt mode with dual backend connections.
// Approved queries go to the fast (primary) node, rejected queries go to the shunt node.
// Write queries and transactions are blocked entirely.
// database is the client's connected database for proper metadata lookup.
// maskMessage applies masking to a Query or Parse message. It returns the
// message to forward (the original when masking is off or changes nothing).
// An error means masking failed and the query must not be forwarded:
// masking is a privacy control, so a parser edge case must not bypass it.
func (p *Proxy) maskMessage(msg pgproto3.FrontendMessage, query string) (pgproto3.FrontendMessage, error) {
	return p.maskParsed(msg, newParsedQuery(query))
}

// maskParsed is maskMessage for the query text pq (nil for none). The masker
// parses the text itself, and its rewrite is new text.
func (p *Proxy) maskParsed(msg pgproto3.FrontendMessage, pq *parsedQuery) (pgproto3.FrontendMessage, error) {
	if pq == nil || pq.sql == "" || p.masker == nil || !p.masker.IsEnabled() {
		return msg, nil
	}
	query := pq.sql
	ctx, cancel := context.WithTimeout(context.Background(), analysisTimeout)
	rewrittenQuery, err := p.masker.RewriteQuery(ctx, query)
	cancel()
	if err != nil {
		if errors.Is(err, masking.ErrUnverifiedQuery) {
			slog.Warn("masking could not verify query, refusing (MASKING_UNSAFE_MODE=refuse)", "fingerprint", pq.fingerprint(), "error", err)
		} else {
			slog.Error("masking failed, blocking query to protect sensitive data", "fingerprint", pq.fingerprint(), "error", err)
		}
		return nil, err
	}
	if rewrittenQuery == query {
		return msg, nil
	}
	slog.Debug("query masked", "original", query, "rewritten", rewrittenQuery)
	switch m := msg.(type) {
	case *pgproto3.Query:
		return &pgproto3.Query{String: rewrittenQuery}, nil
	case *pgproto3.Parse:
		return &pgproto3.Parse{Name: m.Name, Query: rewrittenQuery, ParameterOIDs: m.ParameterOIDs}, nil
	}
	return msg, nil
}

func maskingFailedResponse() []byte {
	return createErrorResponse("query blocked: masking failed", "Masking encountered a parse error on this query.", "Check query syntax or contact your DBA")
}

func (p *Proxy) proxyQueryPhaseShunt(clientConn, fastConn net.Conn, database string) string {
	client := pgproto3.NewBackend(clientConn, clientConn)
	client.SetMaxBodyLen(int(p.msgSizeLimit()))
	fastServer := pgproto3.NewFrontend(fastConn, fastConn)

	// Retrieve connection context for audit trail
	var clientIP, username, analysisRole string
	if connCtx, ok := p.loadConnContext(clientConn); ok {
		clientIP = connCtx.clientIP
		username = connCtx.username
		analysisRole = connCtx.analysisRole
		// Use database from context if different
		if connCtx.database != database {
			slog.Warn("database mismatch between startup and query phase (shunt)",
				"startup_db", connCtx.database,
				"query_db", database)
		}
	} else {
		// Fallback if context not found
		clientIP = extractIPFromAddr(clientConn.RemoteAddr().String())
		username = ""
		slog.Debug("connection context not found (shunt), using fallback", "client", clientIP)
	}

	// Channel for serializing writes to clientConn (prevents race condition)
	clientWrites := make(chan []byte, 64)
	done := make(chan struct{})
	var closeOnce sync.Once
	var closeReason string
	closeDone := func(reason string) {
		closeOnce.Do(func() {
			closeReason = reason
			close(done)
		})
	}
	var wg sync.WaitGroup
	// What each node owes the client; see shuntRouter.
	replies := [2]*nodeReplies{newNodeReplies(), newNodeReplies()}

	// Statement ledgers (see stmtLedger): the fast node's, and one per
	// shunt connection.
	fastLedger := newStmtLedger()

	// Shunt connection (lazy initialized)
	var shuntConn net.Conn
	var shuntServer *pgproto3.Frontend
	var shuntLedger *stmtLedger
	var shuntMu sync.Mutex // Protects shuntConn/shuntServer initialization

	// Helper to get or create shunt connection
	getShuntConn := func() (net.Conn, *stmtLedger, error) {
		shuntMu.Lock()
		defer shuntMu.Unlock()

		// Never open a shunt connection once the session is tearing down: the
		// teardown would not see it, so it and its reader goroutine would leak
		// (and the reader could block wg.Wait forever).
		select {
		case <-done:
			return nil, nil, errors.New("session closed")
		default:
		}

		if shuntConn != nil {
			return shuntConn, shuntLedger, nil
		}

		slog.Info("establishing shunt connection", "addr", p.shuntAddr)
		conn, err := p.connectBackend(p.shuntAddr, p.shuntSSLMode, p.shuntTLSConfig)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to connect to shunt node: %w", err)
		}

		// Perform startup/auth with shunt node using same credentials
		// We need to replay the startup sequence
		if err := p.proxyStartupPhaseForShunt(clientConn, conn); err != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("shunt node auth failed: %w", err)
		}
		// connectBackend's deadline covered the startup; queries run unbounded.
		noteDeadlineErr(conn.SetDeadline(time.Time{}))

		// The startup above can take a while; re-check under the same lock.
		select {
		case <-done:
			_ = conn.Close()
			return nil, nil, errors.New("session closed")
		default:
		}

		shuntConn = conn
		shuntServer = pgproto3.NewFrontend(conn, conn)
		shuntLedger = newStmtLedger()
		reader, ledger := shuntServer, shuntLedger

		// Start shunt server -> client forwarding goroutine
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer recoverSession("shunt reader", closeDone)
			for {
				msg, err := reader.Receive()
				if err != nil {
					if err != io.EOF {
						slog.Debug("error receiving from shunt server", "error", err)
					}
					// Forget the dead connection so the next shunted query reconnects
					// instead of writing into a closed socket for the rest of the session.
					shuntMu.Lock()
					if shuntConn == conn {
						shuntConn = nil
						shuntServer = nil
					}
					shuntMu.Unlock()
					_ = conn.Close()
					// Replies the client is waiting for will not come.
					if replies[slowNode].busy() {
						closeDone("shunt server read error")
					}
					return
				}
				slog.Debug("shunt server message", "type", fmt.Sprintf("%T", msg))
				ledger.observe(msg)
				out, err := shuntReaderMessage(replies[slowNode], msg, createShuntedQueryError)
				if err != nil {
					slog.Debug("dropping shunt server message", "error", err)
				}
				for _, b := range out {
					if !sendToClient(clientWrites, done, b) {
						return
					}
				}
			}
		}()

		return shuntConn, shuntLedger, nil
	}

	// Client writer goroutine - sole owner of clientConn writes
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recoverSession("client writer", closeDone)
		runClientWriter(clientConn, clientWrites, done, closeDone)
	}()
	p.startSessionExpiry(clientConn, clientWrites, done, closeDone, &wg)

	// Fast server -> Client forwarding
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recoverSession("fast server reader", closeDone)
		for {
			msg, err := fastServer.Receive()
			if err != nil {
				if !isCleanClose(err) {
					slog.Debug("error receiving from fast server", "error", err)
				}
				if isCleanClose(err) {
					closeDone("server closed connection")
				} else {
					closeDone("server read error: " + err.Error())
				}
				return
			}
			logServerMessage(msg)
			fastLedger.observe(msg)
			out, err := shuntReaderMessage(replies[fastNode], msg, nil)
			if err != nil {
				slog.Debug("dropping fast server message", "error", err)
			}
			for _, b := range out {
				if !sendToClient(clientWrites, done, b) {
					return
				}
			}
		}
	}()

	// Client -> Server (with query analysis and routing)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recoverSession("client reader", closeDone)
		r := &shuntRouter{
			p: p, database: database, clientIP: clientIP, username: username, analysisRole: analysisRole,
			fastConn:   fastConn,
			fastLedger: fastLedger,
			getShunt:   getShuntConn,
			replies:    replies,
			done:       done,
			closeDone:  closeDone,
			stmts:      map[string]*shuntStatement{},
			sqlStmts:   map[string]shuntNode{},
			prepared:   newPreparedSet(),
		}
		for {
			msg, err := client.Receive()
			if err != nil {
				if !isCleanClose(err) {
					slog.Debug("error receiving from client", "error", err)
				}
				if isCleanClose(err) {
					closeDone("client closed connection")
				} else {
					closeDone("client read error: " + err.Error())
				}
				return
			}

			if _, ok := msg.(*pgproto3.Terminate); ok {
				if encoded, err := msg.Encode(nil); err == nil {
					writeBestEffort(fastConn, encoded)
				}
				closeDone("client sent Terminate")
				return
			}

			// See proxyQueryPhase: after a refusal, discard until Sync.
			if r.skipUntilSync {
				if _, ok := msg.(*pgproto3.Sync); !ok {
					continue
				}
				r.skipUntilSync = false
			}

			// See proxyQueryPhase: each Query's or Parse's text is parsed once.
			pq := messageQuery(msg)

			// Bring the statement records up to date before they are used.
			if !r.settle(statementNames(msg, pq)) {
				return
			}

			if errResp := p.sessionPolicyRefusalParsed(msg, pq); errResp != nil {
				slog.Warn("refusing client message by session policy (shunt)", "type", fmt.Sprintf("%T", msg))
				if !r.refuse(msg, errResp) {
					return
				}
				continue
			}

			if !r.handle(msg, pq) {
				return
			}
		}
	}()

	<-done
	// Cleanup
	noteDeadlineErr(clientConn.SetReadDeadline(time.Now()))
	noteDeadlineErr(fastConn.SetReadDeadline(time.Now()))
	// See proxyQueryPhase: a write into a backend that stopped reading.
	noteDeadlineErr(fastConn.SetWriteDeadline(time.Now()))
	shuntMu.Lock()
	if shuntConn != nil {
		noteDeadlineErr(shuntConn.SetDeadline(time.Now()))
		_ = shuntConn.Close()
	}
	shuntMu.Unlock()
	// clientWrites is never closed; see proxyQueryPhase.
	wg.Wait()
	return closeReason
}

// proxyStartupPhaseForShunt performs authentication with the shunt node.
// It logs in with the credentials from SHUNT_NODE_URL, to the client's
// database with the client's session parameters (application_name carries
// a JWT user's identity), and then takes on the client's identity: the
// per-user role in JWT mode, and in password mode the client's own user
// (SET ROLE, which needs the shunt account to be a member of it), unless
// SHUNT_RUN_AS_SERVICE_ACCOUNT keeps the shunt account.
func (p *Proxy) proxyStartupPhaseForShunt(clientConn, shuntConn net.Conn) error {
	cc, _ := p.loadConnContext(clientConn)
	params := map[string]string{}
	database, role := p.shuntDatabase, ""
	if cc != nil {
		for k, v := range cc.sessionParams {
			params[k] = v
		}
		if cc.database != "" {
			database = cc.database
		}
		role = p.shuntRole(cc)
	}
	params["user"] = p.shuntUser
	params["database"] = database

	// Calculate message size: [length(4)][protocol(4)][params...][null]
	msgLen := 4 + 4 // length + protocol version
	for k, v := range params {
		msgLen += len(k) + 1 + len(v) + 1 // key\0value\0
	}
	msgLen++ // final \0

	buf := make([]byte, msgLen)
	binary.BigEndian.PutUint32(buf[0:4], uint32(msgLen))
	binary.BigEndian.PutUint32(buf[4:8], 196608) // Protocol 3.0

	pos := 8
	for k, v := range params {
		copy(buf[pos:], k)
		pos += len(k)
		buf[pos] = 0
		pos++
		copy(buf[pos:], v)
		pos += len(v)
		buf[pos] = 0
		pos++
	}
	buf[pos] = 0 // Final null terminator

	// Send startup message
	if _, err := shuntConn.Write(buf); err != nil {
		return fmt.Errorf("failed to send startup to shunt: %w", err)
	}

	// Read responses until ReadyForQuery or error
	header := make([]byte, 5)
	for {
		if _, err := io.ReadFull(shuntConn, header); err != nil {
			return fmt.Errorf("failed to read shunt response: %w", err)
		}

		msgType := header[0]
		msgLen := binary.BigEndian.Uint32(header[1:5])
		if msgLen < 4 || msgLen > p.msgSizeLimit() {
			return fmt.Errorf("invalid shunt message size: %d", msgLen)
		}

		body := make([]byte, msgLen-4)
		if len(body) > 0 {
			if _, err := io.ReadFull(shuntConn, body); err != nil {
				return fmt.Errorf("failed to read shunt message body: %w", err)
			}
		}

		switch msgType {
		case 'Z': // ReadyForQuery
			slog.Debug("shunt node ready")
			if role != "" {
				return p.applySessionRole(shuntConn, role, nil)
			}
			return nil
		case 'E': // ErrorResponse
			return fmt.Errorf("shunt node error during startup")
		case 'R': // Authentication
			if len(body) >= 4 && binary.BigEndian.Uint32(body[:4]) == 0 { // AuthenticationOk
				continue
			}
			if err := p.answerBackendAuth(shuntConn, p.shuntTLSConfig, p.shuntUser, p.shuntPassword, body, "shunt node"); err != nil {
				return err
			}
		}
		if msgType == 'K' {
			p.noteShuntKey(clientConn, body)
		}
		// Other messages (S=ParameterStatus) - continue
	}
}

// sendPasswordMessage sends a cleartext password response to the server.
func (p *Proxy) sendPasswordMessage(conn net.Conn, password string) error {
	// Password message: 'p' + length(4) + password + null
	msgLen := 4 + len(password) + 1
	buf := make([]byte, 1+msgLen)
	buf[0] = 'p'
	binary.BigEndian.PutUint32(buf[1:5], uint32(msgLen)) //nolint:gosec // G115: SCRAM messages and configured passwords are far below 4 GiB
	copy(buf[5:], password)
	buf[5+len(password)] = 0

	_, err := conn.Write(buf)
	return err
}

// sendMD5PasswordMessage sends an MD5-hashed password response to the server.
func (p *Proxy) sendMD5PasswordMessage(conn net.Conn, user, password string, salt []byte) error {
	// MD5 password: "md5" + md5(md5(password + user) + salt)
	import_hash := md5.Sum([]byte(password + user)) //nolint:gosec // G401: MD5 password auth as the Postgres protocol defines it, gated by ALLOW_MD5_AUTH
	inner := hex.EncodeToString(import_hash[:])
	outer_hash := md5.Sum([]byte(inner + string(salt))) //nolint:gosec // G401: as above
	md5pass := "md5" + hex.EncodeToString(outer_hash[:])

	return p.sendPasswordMessage(conn, md5pass)
}

// roleTag identifies an analysis role in the approval cache without storing
// its name. The service account (empty role) has an empty tag.
func roleTag(role string) string {
	if role == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("pgproxy-analysis-role\x00" + role))
	return hex.EncodeToString(sum[:8])
}

// cachedVerdictText replaces a cached verdict's text analysed for another role.
const cachedVerdictText = "query refused by a cached analysis verdict"

// cachedReasonFor returns the cached reason when it was analysed for the
// same role as the client's, and neutral text otherwise: the analysis tools
// showed that role's view of the catalog, which can name objects this client
// may not read.
func cachedReasonFor(cached *cache.ApprovedQuery, analysisRole string) string {
	if cached.AnalyzedFor == roleTag(analysisRole) {
		return cached.Reason
	}
	if cached.Status == cache.StatusApproved {
		return "approved by a cached analysis verdict"
	}
	return cachedVerdictText
}

// analyzeQueryShuntUsing analyzes a query for shunt mode routing, with the
// approval cache to read and write; nil analyses without one.
// Returns (approved, shunted, reason).
// In shunt mode: approved queries go to fast node, rejected queries are shunted.
// database is the client's connected database for accurate metadata lookup.
func (p *Proxy) analyzeQueryShuntUsing(approvals cache.ApprovalCache, database, query, clientIP, username, analysisRole string) (approved bool, shunted bool, reason string) {
	return p.analyzeShuntParsed(approvals, database, newParsedQuery(query), clientIP, username, analysisRole)
}

// analyzeShuntParsed is analyzeQueryShuntUsing for the query text pq.
func (p *Proxy) analyzeShuntParsed(approvals cache.ApprovalCache, database string, pq *parsedQuery, clientIP, username, analysisRole string) (approved bool, shunted bool, reason string) {
	query := pq.sql
	if p.analyzer == nil {
		// No agent configured - all queries go to fast node
		return true, false, "passthrough mode"
	}

	if pq.skipAnalysis() {
		// System queries go to fast node
		return true, false, "system query"
	}

	// Query filter applies in shunt mode too: matching queries go to the fast node unanalysed.
	if p.queryFilter != nil && p.queryFilter.ShouldFilter(query) {
		return true, false, "matched filter pattern"
	}

	ctx, cancel := context.WithTimeout(context.Background(), analysisTimeout)
	defer cancel()

	fingerprint := pq.fingerprint()
	cacheKey := pq.approvalCacheKey(database)

	// Check cache first
	if approvals != nil {
		cached, err := approvals.Get(ctx, cacheKey)
		if err != nil {
			slog.Error("cache error", "error", err)
		} else if cached != nil {
			slog.Debug("cache hit (shunt)", "fingerprint", fingerprint[:8], "status", cached.Status, "shunted", cached.Shunted)

			// Report for audit trail with routing info
			routedTo := reporter.RoutedToFast
			if cached.Shunted {
				routedTo = reporter.RoutedToShunt
			}
			p.reportIssue(ctx, query, fingerprint, cached.Reason, cached.Details, "", clientIP, database, username,
				cached.Status == cache.StatusApproved, false, true, routedTo)

			reason := cachedReasonFor(cached, analysisRole)
			if cached.Shunted {
				return false, true, reason + " (cached, shunted)"
			}
			return cached.Status == cache.StatusApproved, false, reason + " (cached)"
		}
		slog.Debug("cache miss (shunt)", "fingerprint", fingerprint[:8])
	}

	// Analyze with agent (pass database for per-database metadata).
	// Query text can carry customer data in literals: it is logged only at debug.
	slog.Info("analyzing query for database (shunt mode)", "database", database, "fingerprint", fingerprint)
	slog.Debug("analyzing query text", "query_preview", truncateForLog(query, 80))

	// Track LLM analysis latency (for logging only; shunt mode doesn't use separate metrics table yet)
	llmStart := time.Now()
	decision, err := p.analyzer.AnalyzeQuery(agent.WithClientRole(ctx, analysisRole), database, query)
	_ = int(time.Since(llmStart).Milliseconds()) // TODO: Add metrics tracking for shunt mode

	if err != nil {
		if p.analysisFailClosed {
			slog.Error("agent error, refusing query (ANALYSIS_FAILURE_MODE=closed)", "database", database, "error", err)
			return false, false, analysisUnavailableReason
		}
		// On error, allow query to fast node (fail-open)
		slog.Error("agent error, routing to fast node", "database", database, "error", err)
		return true, false, "analysis error - fail open"
	}

	// Cache the decision
	if approvals != nil {
		status := cache.StatusApproved
		shuntedFlag := false
		if !decision.Approved {
			status = cache.StatusRejected
			shuntedFlag = true // In shunt mode, rejected = shunted
		}
		approval := &cache.ApprovedQuery{
			Query:       p.storableQuery(query, fingerprint),
			Fingerprint: fingerprint,
			Status:      status,
			Reason:      decision.Reason,
			Details:     p.storableDetails(decision.Details),
			DecidedAt:   time.Now(),
			Shunted:     shuntedFlag,
			AnalyzedFor: roleTag(analysisRole),
		}
		if err := approvals.Set(ctx, cacheKey, approval, approvalCacheTTL); err != nil {
			slog.Error("cache set error", "error", err)
		} else {
			slog.Debug("cache set (shunt)", "fingerprint", fingerprint[:8], "status", status, "shunted", shuntedFlag)
		}
	}

	// Report with routing info
	routedTo := reporter.RoutedToFast
	if !decision.Approved {
		routedTo = reporter.RoutedToShunt
	}
	p.reportIssue(ctx, query, fingerprint, decision.Reason, decision.Details, decision.SuggestedFix, clientIP, database, username,
		decision.Approved, false, false, routedTo)

	if decision.Approved {
		slog.Info("query approved (shunt mode) -> fast node", "reason", decision.Reason)
		return true, false, decision.Reason
	}

	slog.Warn("query rejected (shunt mode) -> shunt node", "reason", decision.Reason)
	return false, true, decision.Reason
}

// analyzeQueryUsing synchronously analyzes a query and returns whether it
// should be allowed, with the approval cache to read and write; nil analyses
// without one.
// Returns (approved, reason, details, suggestedFix, llmLatencyMs).
// In non-blocking mode, issues are logged but queries are always approved.
// database is the client's connected database for accurate metadata lookup.
func (p *Proxy) analyzeQueryUsing(approvals cache.ApprovalCache, database, query, clientIP, username, analysisRole string) (bool, string, string, string, *int) {
	return p.analyzeParsed(approvals, database, newParsedQuery(query), clientIP, username, analysisRole)
}

// analyzeParsed is analyzeQueryUsing for the query text pq.
func (p *Proxy) analyzeParsed(approvals cache.ApprovalCache, database string, pq *parsedQuery, clientIP, username, analysisRole string) (bool, string, string, string, *int) {
	query := pq.sql
	if p.analyzer == nil {
		// No agent configured - allow query through
		return true, "passthrough mode", "", "", nil
	}

	if strings.TrimSpace(query) == "" {
		slog.Debug("query skipped (empty)", "database", database)
		return true, "empty query", "", "", nil
	}

	if pq.skipAnalysis() {
		slog.Debug("query skipped (system/catalog query)",
			"database", database,
			"query_preview", truncateForLog(query, 80),
		)
		return true, "system query", "", "", nil
	}

	// Check query filter - queries matching patterns bypass analysis
	if p.queryFilter != nil && p.queryFilter.ShouldFilter(query) {
		slog.Info("query matched filter, bypassing analysis")
		slog.Debug("filtered query text", "query_prefix", truncateForLog(query, 80))
		return true, "matched filter pattern", "", "", nil
	}

	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), analysisTimeout)
	defer cancel()

	// Generate fingerprint for cache lookup. The cache key is scoped to the
	// database: an approval decided against one database's tables and indexes
	// says nothing about the same query text against another.
	fingerprint := pq.fingerprint()
	cacheKey := pq.approvalCacheKey(database)

	// Check cache first
	if approvals != nil {
		cached, err := approvals.Get(ctx, cacheKey)
		if err != nil {
			slog.Error("cache error", "error", err)
		} else if cached != nil {
			slog.Debug("cache hit", "fingerprint", fingerprint[:8], "status", cached.Status, "reason", cached.Reason)
			approved := cached.Status == cache.StatusApproved

			// Report cached result for audit trail (not in shunt mode, so no routing)
			wasBlocked := !approved && p.mode == config.ModeBlocking
			p.reportIssue(ctx, query, fingerprint, cached.Reason, cached.Details, "", clientIP, database, username, approved, wasBlocked, true, reporter.RoutedToNone)

			// In non-blocking mode, always approve but report the issue
			reason, details := cachedReasonFor(cached, analysisRole), cached.Details
			if reason != cached.Reason {
				details = ""
			}
			if !approved && p.mode == config.ModeNonBlocking {
				return true, reason + " (logged, non-blocking)", details, "", nil
			}
			return approved, reason + " (cached)", details, "", nil
		}
		slog.Debug("cache miss", "fingerprint", fingerprint[:8])
	}

	// Analyze with agent (pass database for per-database metadata).
	// Query text can carry customer data in literals: it is logged only at debug.
	slog.Info("analyzing query for database", "database", database, "fingerprint", fingerprint)
	slog.Debug("analyzing query text", "query_preview", truncateForLog(query, 80))

	// Track LLM analysis latency
	llmStart := time.Now()
	decision, err := p.analyzer.AnalyzeQuery(agent.WithClientRole(ctx, analysisRole), database, query)
	llmLatencyMs := int(time.Since(llmStart).Milliseconds())

	if err != nil {
		if p.analysisFailClosed {
			slog.Error("agent error, refusing query (ANALYSIS_FAILURE_MODE=closed)", "database", database, "error", err)
			return false, analysisUnavailableReason, "Query analysis failed or timed out, and this proxy refuses queries it could not analyse.", "Retry shortly.", &llmLatencyMs
		}
		// On error or timeout, allow query through (fail-open)
		slog.Error("agent error, allowing query", "database", database, "error", err)
		return true, "analysis error - fail open", "", "", &llmLatencyMs
	}

	// Cache the decision
	if approvals != nil {
		status := cache.StatusApproved
		if !decision.Approved {
			status = cache.StatusRejected
		}
		approval := &cache.ApprovedQuery{
			Query:       p.storableQuery(query, fingerprint),
			Fingerprint: fingerprint,
			Status:      status,
			Reason:      decision.Reason,
			Details:     p.storableDetails(decision.Details),
			DecidedAt:   time.Now(),
			AnalyzedFor: roleTag(analysisRole),
		}
		if err := approvals.Set(ctx, cacheKey, approval, approvalCacheTTL); err != nil {
			slog.Error("cache set error", "error", err)
		} else {
			slog.Debug("cache set", "fingerprint", fingerprint[:8], "status", status)
		}
	}

	if decision.Approved {
		slog.Info("query approved", "reason", decision.Reason)
		if decision.Details != "" {
			slog.Debug("agent details", "details", decision.Details)
		}
	} else {
		slog.Warn("query rejected", "reason", decision.Reason)
		if decision.Details != "" {
			slog.Debug("agent details", "details", decision.Details)
		}
		if decision.SuggestedFix != "" {
			_, fix := reporter.StorableLLMText("", decision.SuggestedFix, p.storeRawQuery)
			slog.Info("suggested fix", "fix", fix)
		}
	}

	// Report all analysis results (best effort audit trail, not in shunt mode so no routing)
	wasBlocked := !decision.Approved && p.mode == config.ModeBlocking
	p.reportIssue(ctx, query, fingerprint, decision.Reason, decision.Details, decision.SuggestedFix, clientIP, database, username, decision.Approved, wasBlocked, false, reporter.RoutedToNone)

	// In non-blocking mode, allow rejected queries through
	if !decision.Approved && p.mode == config.ModeNonBlocking {
		return true, decision.Reason + " (logged, non-blocking)", decision.Details, decision.SuggestedFix, &llmLatencyMs
	}

	return decision.Approved, decision.Reason, decision.Details, decision.SuggestedFix, &llmLatencyMs
}

// prewarmMetadataCache eagerly loads and caches metadata for a database immediately after connection
// This ensures metadata is saved to Valkey right away, not waiting for the first analyzed query
func (p *Proxy) prewarmMetadataCache(database string) {
	if p.analyzer == nil {
		slog.Debug("analyzer not configured, skipping metadata prewarm")
		return
	}

	if database == "" {
		slog.Debug("empty database name, skipping metadata prewarm")
		return
	}

	slog.Debug("prewarming metadata cache for database", "database", database)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := p.analyzer.WarmupDatabase(ctx, database); err != nil {
		slog.Warn("metadata prewarm failed, will load on first query",
			"database", database,
			"error", err,
		)
		return
	}

	slog.Debug("metadata prewarm completed", "database", database)
}

// storableQuery returns what may be persisted for a query (cache entries,
// metrics): the full text only when STORE_RAW_QUERY is enabled, otherwise the
// fingerprint, because literals can carry customer data.
func (p *Proxy) storableQuery(query, fingerprint string) string {
	if p.storeRawQuery {
		return query
	}
	return fingerprint
}

// storableDetails is the LLM's details as they may be cached: with
// constants removed unless STORE_RAW_QUERY is enabled.
func (p *Proxy) storableDetails(details string) string {
	d, _ := reporter.StorableLLMText(details, "", p.storeRawQuery)
	return d
}

// reportIssue logs a query analysis result to the configured reporter.
// Reports both approved and rejected queries for audit purposes.
// Note: Performance metrics (latency) are tracked separately in query_metrics table.
func (p *Proxy) reportIssue(_ context.Context, query, fingerprint, reason, details, suggestedFix, clientIP, database, username string, approved, wasBlocked, cacheHit bool, routedTo reporter.RoutedTo) {
	if p.reporter == nil {
		return
	}

	// Determine severity based on approval status and reason
	var severity reporter.Severity
	if approved {
		severity = reporter.SeverityInfo
	} else if strings.Contains(strings.ToLower(reason), "critical") ||
		strings.Contains(strings.ToLower(reason), "dangerous") ||
		strings.Contains(strings.ToLower(reason), "full table scan") {
		severity = reporter.SeverityCritical
	} else if strings.Contains(strings.ToLower(reason), "minor") ||
		strings.Contains(strings.ToLower(reason), "suggestion") {
		severity = reporter.SeverityInfo
	} else {
		severity = reporter.SeverityWarning
	}

	// Store only the fingerprint by default to avoid persisting sensitive literals
	// (WHERE email='...', WHERE ssn='...') in the audit trail (IPT-016).
	// Set STORE_RAW_QUERY=true to opt in to full query text storage.
	storedQuery := fingerprint
	if p.storeRawQuery {
		storedQuery = query
	}
	// The LLM's details and suggested fix echo the query's literals too.
	details, suggestedFix = reporter.StorableLLMText(details, suggestedFix, p.storeRawQuery)

	issue := &reporter.QueryIssue{
		Timestamp:    time.Now(),
		Query:        storedQuery,
		Fingerprint:  fingerprint,
		Reason:       reason,
		Details:      details,
		SuggestedFix: suggestedFix,
		Severity:     severity,
		ClientIP:     clientIP,
		Database:     database,
		Username:     username,
		Approved:     approved,
		WasBlocked:   wasBlocked,
		CacheHit:     cacheHit,
		RoutedTo:     routedTo,
	}

	// Written by the audit queue, off the query path.
	p.audit.submit(func(ctx context.Context) {
		if err := p.reporter.Report(ctx, issue); err != nil {
			slog.Error("reporter error", "error", err)
		}
	})
}
