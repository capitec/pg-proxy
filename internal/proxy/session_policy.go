package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/config"
	"pgproxy/internal/masking"
)

// SessionPolicy holds the JWT session settings. It only has an effect when
// an Authenticator is configured.
type SessionPolicy struct {
	// AllowJWTWithoutTLS accepts a JWT from a client connection that is not
	// TLS (ALLOW_JWT_WITHOUT_TLS). Off by default.
	AllowJWTWithoutTLS bool

	// MaxSessionLifetime closes a JWT session this long after login, or at
	// the token's exp if that is sooner. 0 means at the token's exp.
	MaxSessionLifetime time.Duration

	// RoleClaim names the token claim whose value selects the Postgres role
	// the session runs as (per-user roles). Empty: every JWT user shares the
	// backend service role.
	RoleClaim string

	// RoleMap maps claim values to Postgres roles. A value with no entry is
	// used as the role name itself.
	RoleMap map[string]string

	// AllowedPGRoles is the allowlist of roles the proxy may SET ROLE to.
	AllowedPGRoles []string
}

// jwtMode reports whether clients authenticate with a JWT and share the
// backend service account.
func (p *Proxy) jwtMode() bool { return p.authenticator != nil }

// maskingEnabled reports whether query masking is active.
func (p *Proxy) maskingEnabled() bool { return p.masker != nil && p.masker.IsEnabled() }

// perUserRoles reports whether each JWT session runs as its own Postgres role.
func (p *Proxy) perUserRoles() bool { return p.jwtMode() && p.session.RoleClaim != "" }

// shuntRole is the role a client's shunt session runs as ("" for the shunt
// account itself): its per-user role in JWT mode, its own user in password
// mode.
func (p *Proxy) shuntRole(cc *connContext) string {
	if cc.pgRole != "" || p.jwtMode() {
		return cc.pgRole
	}
	if p.shuntAsServiceAccount {
		return ""
	}
	return cc.username
}

// changesShuntRole reports whether query, about to run on the shunt node,
// changes the session role there (RESET ROLE, DISCARD ALL, set_config) in
// password mode, where the shunt session runs SET ROLE to the client's user:
// the client would get the shunt account's privileges. On the fast node the
// session is the client's own, so it may.
func (p *Proxy) changesShuntRole(pq *parsedQuery) bool {
	if p.jwtMode() || p.shuntAsServiceAccount {
		return false // JWT sessions: sessionPolicyRefusal
	}
	r, ok := pq.sessionRisks()
	return ok && r.changesRole
}

func shuntRoleChangeError() []byte {
	return createErrorResponse("changing the session role is not allowed on the shunt node",
		"In shunt mode, queries sent to the shunt node run as your role, which they cannot change.",
		"Change the role in a separate, cheap query")
}

// jwtTransportAllowed reports whether a JWT may be requested over conn: only
// over TLS, unless ALLOW_JWT_WITHOUT_TLS is set.
func (p *Proxy) jwtTransportAllowed(conn net.Conn) bool {
	if p.session.AllowJWTWithoutTLS {
		return true
	}
	return isTLSConn(conn)
}

// errNoAllowedRole is returned when per-user roles are on and the token
// resolves to no role in the allowlist.
var errNoAllowedRole = errors.New("token does not resolve to an allowed Postgres role")

// claimSession is implemented by sessions that expose raw token claims.
type claimSession interface {
	GetClaim(name string) interface{}
}

// expirySession is implemented by sessions that expose the token's exp.
type expirySession interface {
	GetExpiresAt() time.Time
}

// resolvePGRole returns the Postgres role the session must run as, or "" when
// per-user roles are off. The claim may be a string or an array of strings;
// the first value that maps to an allowed role wins.
func (p *Proxy) resolvePGRole(s AuthSession) (string, error) {
	if !p.perUserRoles() {
		return "", nil
	}
	cs, ok := s.(claimSession)
	if !ok {
		return "", errNoAllowedRole
	}
	var values []string
	switch v := cs.GetClaim(p.session.RoleClaim).(type) {
	case string:
		values = []string{v}
	case []string:
		values = v
	case []interface{}:
		for _, e := range v {
			if str, ok := e.(string); ok {
				values = append(values, str)
			}
		}
	}
	for _, v := range values {
		role := v
		if mapped, ok := p.session.RoleMap[v]; ok {
			role = mapped
		}
		for _, allowed := range p.session.AllowedPGRoles {
			if role == allowed {
				return role, nil
			}
		}
	}
	return "", errNoAllowedRole
}

// quoteIdent quotes a Postgres identifier.
func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// applySessionRole runs SET ROLE on a freshly authenticated backend
// connection and waits for its ReadyForQuery. ParameterStatus messages it
// causes are forwarded to forwardTo when that is not nil.
func (p *Proxy) applySessionRole(conn net.Conn, role string, forwardTo net.Conn) error {
	if strings.ContainsRune(role, 0) {
		return fmt.Errorf("invalid role name")
	}
	q, err := (&pgproto3.Query{String: "SET ROLE " + quoteIdent(role)}).Encode(nil)
	if err != nil {
		return fmt.Errorf("failed to encode SET ROLE: %w", err)
	}
	if _, err := conn.Write(q); err != nil {
		return fmt.Errorf("failed to send SET ROLE: %w", err)
	}
	header := make([]byte, 5)
	var backendErr string
	for {
		if _, err := io.ReadFull(conn, header); err != nil {
			return fmt.Errorf("failed to read SET ROLE reply: %w", err)
		}
		msgLen := binary.BigEndian.Uint32(header[1:5])
		if msgLen < 4 || msgLen > p.msgSizeLimit() {
			return fmt.Errorf("invalid server message size: %d", msgLen)
		}
		body := make([]byte, msgLen-4)
		if _, err := io.ReadFull(conn, body); err != nil {
			return fmt.Errorf("failed to read SET ROLE reply: %w", err)
		}
		switch header[0] {
		case 'E':
			backendErr = parseErrorFields(body)
		case 'S':
			if forwardTo != nil {
				if _, err := forwardTo.Write(append(append([]byte{}, header...), body...)); err != nil {
					return err
				}
			}
		case 'Z':
			if backendErr != "" {
				return fmt.Errorf("SET ROLE %s failed: %s", quoteIdent(role), backendErr)
			}
			return nil
		}
	}
}

// sessionDeadline returns when a JWT session must be closed: the token's exp,
// or MaxSessionLifetime after login if that is sooner. Zero means never.
func (p *Proxy) sessionDeadline(s AuthSession) time.Time {
	var deadline time.Time
	if es, ok := s.(expirySession); ok {
		deadline = es.GetExpiresAt()
	}
	if p.session.MaxSessionLifetime > 0 {
		if capAt := time.Now().Add(p.session.MaxSessionLifetime); deadline.IsZero() || capAt.Before(deadline) {
			deadline = capAt
		}
	}
	return deadline
}

// startSessionExpiry closes the session when its JWT deadline passes, after
// queueing a FATAL ErrorResponse for the client.
func (p *Proxy) startSessionExpiry(clientConn net.Conn, clientWrites chan<- []byte, done <-chan struct{}, closeDone func(string), wg *sync.WaitGroup) {
	cc, ok := p.loadConnContext(clientConn)
	if !ok {
		return
	}
	deadline := cc.expiresAt
	if deadline.IsZero() {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		select {
		case <-t.C:
			slog.Info("closing session: access token expired", "client", clientConn.RemoteAddr().String())
			sendToClient(clientWrites, done, createSessionExpiredResponse())
			closeDone("access token expired")
		case <-done:
		}
	}()
}

// createSessionExpiredResponse is the FATAL error sent before a session is
// closed because its token expired.
func createSessionExpiredResponse() []byte {
	errResp := &pgproto3.ErrorResponse{
		Severity:            "FATAL",
		SeverityUnlocalized: "FATAL",
		Code:                "57P01", // admin_shutdown
		Message:             "terminating connection: access token expired",
		Hint:                "Reconnect with a fresh token.",
		Routine:             "auth",
	}
	encoded := encodeMessage(errResp)
	return encoded
}

// sessionPolicyRefusal returns an ErrorResponse for a client message the
// session policy forbids, or nil. It is checked before analysis and masking.
func (p *Proxy) sessionPolicyRefusal(msg pgproto3.FrontendMessage) []byte {
	return p.sessionPolicyRefusalParsed(msg, messageQuery(msg))
}

// sessionPolicyRefusalParsed is sessionPolicyRefusal with the message's
// text already wrapped (messageQuery).
func (p *Proxy) sessionPolicyRefusalParsed(msg pgproto3.FrontendMessage, pq *parsedQuery) []byte {
	var query string
	switch m := msg.(type) {
	case *pgproto3.FunctionCall:
		// FunctionCall runs a function by OID with no SQL text, so it can be
		// neither analysed nor masked, and in shunt mode it would get round
		// the block on writes. It is only forwarded by a passthrough proxy.
		if p.jwtMode() || p.maskingEnabled() || p.analyzer != nil || p.mode == config.ModeShunt {
			return createErrorResponse("function call messages are not allowed",
				"The FunctionCall protocol message bypasses query analysis and masking.",
				"Call the function from a SELECT statement instead.")
		}
		return nil
	case *pgproto3.Query:
		query = m.String
	case *pgproto3.Parse:
		query = m.Query
	default:
		return nil
	}
	if !p.jwtMode() || query == "" {
		return nil
	}
	r, ok := pq.sessionRisks()
	if !ok {
		return nil // Postgres rejects what pg_query cannot parse
	}
	switch {
	case r.opaqueCode:
		return createErrorResponse("DO blocks are not allowed",
			"JWT sessions cannot run anonymous code blocks: their bodies cannot be checked.", "")
	case r.serverActivity && !p.perUserRoles():
		return createErrorResponse("access to server activity is not allowed",
			"JWT users share one database role, so pg_stat_activity, pg_stat_statements and the backend signal functions would expose or affect other users' sessions.",
			"Ask your DBA for per-user roles (OIDC_ROLE_CLAIM).")
	case r.changesRole && p.perUserRoles():
		return createErrorResponse("changing the session role is not allowed",
			"This session runs as the role assigned to your identity.", "")
	case r.changesAppName:
		return createErrorResponse("changing application_name is not allowed",
			"application_name carries your identity for the audit trail.", "")
	case r.changesSearchPath && p.maskingEnabled():
		return createErrorResponse("changing search_path is not allowed",
			"Masking resolves unqualified table names against the default search_path.",
			"Schema-qualify table names instead.")
	}
	return nil
}

// analysisUnavailableReason is the refusal reason when LLM analysis fails and
// ANALYSIS_FAILURE_MODE=closed.
const analysisUnavailableReason = "query refused: analysis unavailable"

// maskingErrorResponse is the reply to a query whose masking failed.
func maskingErrorResponse(err error) []byte {
	if errors.Is(err, masking.ErrUnverifiedQuery) {
		return createErrorResponse("query refused: masking could not verify this query",
			"Masking could not prove that this query does not expose sensitive columns.",
			"Simplify the query or contact your DBA")
	}
	return maskingFailedResponse()
}
