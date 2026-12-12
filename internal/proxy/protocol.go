package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgproto3"
)

// PostgreSQL protocol constants
const (
	sslRequestCode = 80877103
)

// sanitizeAppNameValue strips NUL bytes and ASCII control characters (< 0x20,
// except tab) from a value before it is injected into a PostgreSQL startup
// parameter. NUL bytes are key/value delimiters in the wire protocol and could
// inject additional parameters (IPT-009). Postgres keeps 63 bytes of
// application_name (NAMEDATALEN-1), so the result is cut to 59 bytes, on a
// UTF-8 boundary, for "jwt:"+value to fit whole.
func sanitizeAppNameValue(s string) string {
	const maxBytes = 63 - len("jwt:")
	var b strings.Builder
	for _, r := range s {
		if r == 0 || (r < 0x20 && r != '\t') {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// shouldSkipAnalysis returns true for internal/system queries that should bypass analysis.
// The decision comes from the parsed SQL (see classifyQuery). A query that cannot
// be parsed is analysed: Postgres will almost certainly reject it anyway, and a
// string check here is exactly what used to let "SELECT ... -- pg_catalog" or
// "SET x=1; SELECT ..." skip analysis.
func shouldSkipAnalysis(query string) bool {
	return newParsedQuery(query).skipAnalysis()
}

// skipAnalysis is shouldSkipAnalysis for pq.
func (pq *parsedQuery) skipAnalysis() bool {
	qc, ok := pq.classify()
	if !ok {
		return false
	}
	return qc.skipAnalysis
}

// isWriteQuery returns true if the query can modify data or schema, including
// data-modifying CTEs, multi-statement strings, MERGE, CALL and DO. Functions
// with side effects called from a SELECT are not detectable here.
func isWriteQuery(query string) bool {
	return newParsedQuery(query).isWrite()
}

// isWrite is isWriteQuery for pq.
func (pq *parsedQuery) isWrite() bool {
	if qc, ok := pq.classify(); ok {
		return qc.write
	}
	return isWriteQueryPrefix(pq.sql)
}

// isTransactionQuery returns true if any statement is transaction control.
func isTransactionQuery(query string) bool {
	return newParsedQuery(query).isTransaction()
}

// isTransaction is isTransactionQuery for pq.
func (pq *parsedQuery) isTransaction() bool {
	if qc, ok := pq.classify(); ok {
		return qc.transaction
	}
	return isTransactionQueryPrefix(pq.sql)
}

// isWriteQueryPrefix is the keyword check used only when the query cannot be parsed.
func isWriteQueryPrefix(query string) bool {
	queryUpper := strings.ToUpper(strings.TrimSpace(query))
	for _, kw := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE", "DROP", "CREATE", "ALTER",
		"GRANT", "REVOKE", "COPY", "MERGE", "CALL", "DO", "WITH"} {
		if strings.HasPrefix(queryUpper, kw) {
			return true
		}
	}
	return false
}

// isTransactionQueryPrefix is the keyword check used only when the query cannot be parsed.
func isTransactionQueryPrefix(query string) bool {
	queryUpper := strings.ToUpper(strings.TrimSpace(query))
	return strings.HasPrefix(queryUpper, "BEGIN") ||
		strings.HasPrefix(queryUpper, "START TRANSACTION") ||
		strings.HasPrefix(queryUpper, "COMMIT") ||
		strings.HasPrefix(queryUpper, "ROLLBACK") ||
		strings.HasPrefix(queryUpper, "SAVEPOINT") ||
		strings.HasPrefix(queryUpper, "RELEASE SAVEPOINT")
}

// fingerprintQuery generates a normalized fingerprint for a SQL query.
// It uses pganalyze/pg_query_go to properly parse and normalize SQL, replacing
// constants with placeholders so structurally identical queries match regardless
// of whitespace differences or different literal values.
func fingerprintQuery(query string) string {
	return newParsedQuery(query).fingerprint()
}

// fingerprint is fingerprintQuery for pq.
func (pq *parsedQuery) fingerprint() string {
	if pq.fp != "" {
		return pq.fp
	}
	// Try to normalize using pg_query_go for proper SQL parsing
	normalized, err := pq.normalized()
	if err != nil {
		// Fallback to simple regex-based normalization if parsing fails
		// This handles cases where the query might be invalid SQL but still executable
		slog.Debug("pg_query normalization failed, using fallback", "error", err)
		normalized = fallbackFingerprintQuery(pq.sql)
	} else {
		// pg_query.Normalize() preserves whitespace and case, so we need additional normalization
		// Collapse all whitespace (spaces, tabs, newlines) into single spaces
		normalized = strings.TrimSpace(normalized)
		normalized = whitespaceRe.ReplaceAllString(normalized, " ")

		// Normalize case to uppercase for consistent fingerprinting
		// SQL keywords are case-insensitive, so SELECT and select should match
		normalized = strings.ToUpper(normalized)

		// Normalize IN clause placeholders: IN ($1, $2, $3) -> IN (?)
		// This ensures queries with different numbers of IN clause elements match
		normalized = normalizeInClauses(normalized)
	}

	// Hash the normalized query
	hash := sha256.Sum256([]byte(normalized))
	pq.fp = hex.EncodeToString(hash[:16]) // Use first 16 bytes (32 hex chars)
	return pq.fp
}

// approvalCacheKey is the key an approval is cached under. It is scoped to the
// database the decision was made against, and built from the query rather
// than from fingerprintQuery, which is for logs and grouping and too coarse
// to stand in for a decision:
//   - fingerprintQuery upper-cases the text, so "small" and "SMALL" (two
//     different quoted tables) shared an approval;
//   - Normalize replaces every literal, so LIMIT 10 and LIMIT 1000000000, or
//     generate_series(1,10) and generate_series(1,1e11), shared one too.
//
// The key therefore uses the normalized query with its case and spacing kept,
// plus the literal values that set how many rows a query produces (see
// approvalKeyLiterals). Other literals, e.g. in WHERE, still share a key.
// A query that does not parse is keyed by its full text.
//
// The version prefix keeps entries written under older key schemes from
// being read: "v2:" was keyed by the coarse fingerprint, and "v3:" left out
// the arguments of functions in the select list.
func approvalCacheKey(database, query string) string {
	return newParsedQuery(query).approvalCacheKey(database)
}

// approvalCacheKey is approvalCacheKey for pq.
func (pq *parsedQuery) approvalCacheKey(database string) string {
	material := strings.TrimSpace(pq.sql)
	if normalized, err := pq.normalized(); err == nil {
		material = normalizeInClauses(strings.TrimSpace(normalized))
		if w, err := pq.keyWalk(); err == nil {
			material += "\x00" + strings.Join(w.literals, "\x00")
		} else {
			material = strings.TrimSpace(pq.sql)
		}
	}
	h := sha256.Sum256([]byte("v4\x00" + database + "\x00" + material))
	return "v4:" + hex.EncodeToString(h[:16])
}

// approvalKeyLiterals returns, in a stable order, the constants that
// pg_query.Normalize hides but that change how much work a query does: those
// in LIMIT, OFFSET and FETCH FIRST clauses, and those among the arguments of
// set-returning functions (generate_series, unnest, ...), whether called in
// FROM or in the select list.
//
// Parameters ($1) are not values here: a prepared statement's LIMIT $1 is
// bound later. approvalKeyParams finds those, so they can be analysed at Bind.
func approvalKeyLiterals(query string) ([]string, error) {
	w, err := newParsedQuery(query).keyWalk()
	if err != nil {
		return nil, err
	}
	return w.literals, nil
}

// keyParam is a parameter ($n) where approvalKeyLiterals would record a
// constant: its bound value changes how much work the query does.
type keyParam struct {
	number   int  // n in $n
	location int  // byte offset of the '$' in the query text
	rowCount bool // the whole LIMIT, OFFSET or FETCH FIRST value, alone or cast
	// castToArray: the parameter is cast to an array type where it is
	// written ($1::int[]), so a value of unspecified type is an array.
	castToArray bool
}

// approvalKeyParams returns the parameters of query in the positions
// approvalKeyLiterals records constants from. A query that does not parse
// has none.
func approvalKeyParams(query string) []keyParam {
	return newParsedQuery(query).keyParams()
}

// keyParams is approvalKeyParams for pq.
func (pq *parsedQuery) keyParams() []keyParam {
	w, err := pq.keyWalk()
	if err != nil {
		return nil
	}
	return w.params
}

type keyWalk struct {
	literals []string
	params   []keyParam
}

// keyWalk walks pq's JSON tree for approvalKeyLiterals and
// approvalKeyParams. The result is shared: callers must not modify it.
func (pq *parsedQuery) keyWalk() (*keyWalk, error) {
	if !pq.keyDone {
		pq.keyDone = true
		root, err := pq.json()
		if err != nil {
			pq.keyErr = err
		} else {
			pq.key = &keyWalk{}
			pq.key.walk(root, false, false)
		}
	}
	return pq.key, pq.keyErr
}

// walk visits a pg_query JSON tree in sorted-key order and records every
// A_Const (without its location) and every ParamRef found inside a
// LIMIT/OFFSET expression, a RangeFunction (a function call in FROM), or a
// function call in a select list. Without the catalog it cannot tell which
// functions return sets, so every function call in a select list counts.
//
// inTarget is set within a select list and cleared at each nested SELECT, so
// a subquery's WHERE literals are not recorded just because the subquery sits
// in a select list.
func (w *keyWalk) walk(node any, capture, inTarget bool) {
	switch n := node.(type) {
	case []any:
		for _, item := range n {
			w.walk(item, capture, inTarget)
		}
	case map[string]any:
		if capture {
			if c, ok := n["A_Const"].(map[string]any); ok {
				v := make(map[string]any, len(c))
				for k, val := range c {
					if k != "location" {
						v[k] = val
					}
				}
				b, _ := json.Marshal(v) //nolint:errcheck // v was just decoded from JSON, so it re-encodes without error; map keys are sorted
				w.literals = append(w.literals, string(b))
				return
			}
			if pr, ok := n["ParamRef"].(map[string]any); ok {
				w.addParam(pr, false)
				return
			}
			if tc, ok := n["TypeCast"].(map[string]any); ok {
				if pr := jsonObject(jsonObject(tc["arg"])["ParamRef"]); pr != nil {
					w.addParam(pr, false)
					w.params[len(w.params)-1].castToArray = jsonObject(tc["typeName"])["arrayBounds"] != nil
					return
				}
			}
		}
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			c, t := capture, inTarget
			switch k {
			case "limitCount", "limitOffset":
				if pr := rowCountParam(n[k]); pr != nil {
					w.addParam(pr, true)
					continue
				}
				c = true
			case "RangeFunction":
				c = true
			case "targetList":
				t = true
			case "FuncCall":
				c = c || t
			case "SelectStmt":
				t = false
			}
			w.walk(n[k], c, t)
		}
	}
}

func (w *keyWalk) addParam(pr map[string]any, rowCount bool) {
	// pg_query omits a zero field: $0 has no "number" (and a ParamRef at
	// offset 0 no "location"). Both read as 0, which boundAnalysisText rejects.
	num := jsonInt(pr["number"])
	loc := jsonInt(pr["location"])
	w.params = append(w.params, keyParam{number: int(num), location: int(loc), rowCount: rowCount})
}

// rowCountParam returns the ParamRef when a LIMIT or OFFSET value is a
// parameter on its own ($1) or cast ($1::int).
func rowCountParam(node any) map[string]any {
	n := jsonObject(node)
	if tc, ok := n["TypeCast"].(map[string]any); ok {
		n = jsonObject(tc["arg"])
	}
	return jsonObject(n["ParamRef"])
}

// normalizeInClauses replaces variable-length IN clause placeholders with a single marker
// E.g., "IN ($1, $2, $3)" -> "IN (?)", "IN ($1)" -> "IN (?)"
func normalizeInClauses(query string) string {
	// Match IN clauses with placeholders like: IN ($1, $2, $3) or IN ($1)
	// Replace with: IN (?) to ensure different-length IN clauses produce the same fingerprint
	return inClauseRe.ReplaceAllString(query, "IN (?)")
}

// fallbackFingerprintQuery provides regex-based normalization as a fallback
// when pg_query_go parsing fails (e.g., for PostgreSQL-specific extensions or invalid SQL).
func fallbackFingerprintQuery(query string) string {
	// Normalize whitespace
	normalized := strings.TrimSpace(query)
	normalized = whitespaceRe.ReplaceAllString(normalized, " ")

	// Replace string literals with placeholder
	normalized = stringLitRe.ReplaceAllString(normalized, "'?'")

	// Replace numeric literals with placeholder
	normalized = numericLitRe.ReplaceAllString(normalized, "?")

	return normalized
}

// needsClientResponse determines if a server auth message requires a client response.
func needsClientResponse(msgType byte, body []byte) bool {
	if msgType != 'R' {
		return false
	}
	// Check auth type - only certain auth messages require client response
	if len(body) < 4 {
		return false
	}
	authType := binary.BigEndian.Uint32(body[:4])
	switch authType {
	case 0: // AuthenticationOk - no response needed
		return false
	case 12: // AuthenticationSASLFinal - no response needed
		return false
	default:
		// AuthenticationSASL (10), AuthenticationSASLContinue (11), MD5 (5), Cleartext (3) need response
		return true
	}
}

// createErrorResponse creates a PostgreSQL ErrorResponse message for rejected queries.
// Uses PostgreSQL's structured error format:
// - Message: Short summary
// - Detail: Technical explanation from the agent
// - Hint: The suggested fix SQL
func createErrorResponse(reason, detail, suggestedFix string) []byte {
	errResp := &pgproto3.ErrorResponse{
		Severity:            "ERROR",
		SeverityUnlocalized: "ERROR",
		Code:                "P0001", // raise_exception
		Message:             "Query blocked by SQL Engineer: " + reason,
		Detail:              detail,
		Hint:                suggestedFix,
		Routine:             "sqlengineer",
	}
	encoded := encodeMessage(errResp)
	return encoded
}

// createShuntBlockedError creates an error response for queries blocked in shunt mode
func createShuntBlockedError(reason string) []byte {
	errResp := &pgproto3.ErrorResponse{
		Severity:            "ERROR",
		SeverityUnlocalized: "ERROR",
		Code:                "P0001",
		Message:             "Query blocked in shunt mode: " + reason,
		Detail:              "Shunt mode only allows SELECT queries. Write operations and transactions are not permitted.",
		Hint:                "Use a direct connection for write operations.",
		Routine:             "sqlengineer_shunt",
	}
	encoded := encodeMessage(errResp)
	return encoded
}

// createShuntedQueryError wraps an upstream error with context about the query being shunted
func createShuntedQueryError(upstreamError *pgproto3.ErrorResponse) []byte {
	// Enhance the error message to indicate this was a shunted (bad) query
	errResp := &pgproto3.ErrorResponse{
		Severity:            upstreamError.Severity,
		SeverityUnlocalized: upstreamError.SeverityUnlocalized,
		Code:                upstreamError.Code,
		Message:             upstreamError.Message + " [SHUNTED QUERY - This query was identified as problematic and routed to the slow node]",
		Detail:              upstreamError.Detail,
		Hint:                "Consider optimizing this query. It was rejected by the AI analysis and sent to the penalty box.",
		Position:            upstreamError.Position,
		InternalPosition:    upstreamError.InternalPosition,
		InternalQuery:       upstreamError.InternalQuery,
		Where:               upstreamError.Where,
		SchemaName:          upstreamError.SchemaName,
		TableName:           upstreamError.TableName,
		ColumnName:          upstreamError.ColumnName,
		DataTypeName:        upstreamError.DataTypeName,
		ConstraintName:      upstreamError.ConstraintName,
		File:                upstreamError.File,
		Line:                upstreamError.Line,
		Routine:             upstreamError.Routine,
	}
	encoded := encodeMessage(errResp)
	return encoded
}

// createReadyForQuery creates a ReadyForQuery message to complete the error response.
func createReadyForQuery() []byte {
	return createReadyForQueryStatus('I') // 'I' = idle (not in transaction)
}

// createReadyForQueryStatus builds ReadyForQuery with the given transaction
// status ('I' idle, 'T' in transaction, 'E' failed transaction).
func createReadyForQueryStatus(status byte) []byte {
	switch status {
	case 'I', 'T', 'E':
	default:
		status = 'I'
	}
	rfq := &pgproto3.ReadyForQuery{TxStatus: status}
	encoded := encodeMessage(rfq)
	return encoded
}

// logStartupParams logs the startup parameters from a client connection.
func logStartupParams(body []byte) {
	// Skip protocol version (4 bytes)
	params := body[4:]
	attrs := []any{}
	for len(params) > 1 {
		// Find null terminator for key
		keyEnd := 0
		for keyEnd < len(params) && params[keyEnd] != 0 {
			keyEnd++
		}
		if keyEnd >= len(params) {
			break
		}
		key := string(params[:keyEnd])
		if keyEnd+1 >= len(params) {
			break
		}
		params = params[keyEnd+1:]

		// Find null terminator for value
		valEnd := 0
		for valEnd < len(params) && params[valEnd] != 0 {
			valEnd++
		}
		val := string(params[:valEnd])
		if valEnd+1 > len(params) {
			if key != "" {
				attrs = append(attrs, key, val)
			}
			break
		}
		params = params[valEnd+1:]

		if key != "" {
			attrs = append(attrs, key, val)
		}
	}
	slog.Debug("startup params", attrs...)
}

// logServerRawMessage logs raw server messages during the startup phase.
func logServerRawMessage(msgType byte, body []byte) {
	switch msgType {
	case 'R': // Authentication
		if len(body) >= 4 {
			authType := binary.BigEndian.Uint32(body[:4])
			switch authType {
			case 0:
				slog.Debug("server message", "type", "AuthenticationOk")
			case 3:
				slog.Debug("server message", "type", "AuthenticationCleartextPassword")
			case 5:
				slog.Debug("server message", "type", "AuthenticationMD5Password")
			case 10:
				slog.Debug("server message", "type", "AuthenticationSASL")
			case 11:
				slog.Debug("server message", "type", "AuthenticationSASLContinue")
			case 12:
				slog.Debug("server message", "type", "AuthenticationSASLFinal")
			case 14:
				slog.Debug("server message", "type", "AuthenticationReqIDP")
			default:
				slog.Debug("server message", "type", "Authentication", "auth_type", authType)
			}
		}
	case 'K':
		slog.Debug("server message", "type", "BackendKeyData")
	case 'S':
		slog.Debug("server message", "type", "ParameterStatus")
	case 'Z':
		slog.Debug("server message", "type", "ReadyForQuery")
	case 'E':
		slog.Debug("server message", "type", "ErrorResponse")
	default:
		slog.Debug("server message", "type", string(msgType))
	}
}

// logServerMessage logs parsed server messages during the query phase.
func logServerMessage(msg pgproto3.BackendMessage) {
	switch m := msg.(type) {
	case *pgproto3.ReadyForQuery:
		slog.Debug("server message", "type", "ReadyForQuery", "tx_status", string(m.TxStatus))
	case *pgproto3.RowDescription:
		slog.Debug("server message", "type", "RowDescription", "columns", len(m.Fields))
	case *pgproto3.DataRow:
		slog.Debug("server message", "type", "DataRow", "values", len(m.Values))
	case *pgproto3.CommandComplete:
		slog.Debug("server message", "type", "CommandComplete", "tag", string(m.CommandTag))
	case *pgproto3.ErrorResponse:
		slog.Debug("server message", "type", "ErrorResponse", "severity", m.Severity, "code", m.Code, "message", m.Message)
	case *pgproto3.ParseComplete:
		slog.Debug("server message", "type", "ParseComplete")
	case *pgproto3.BindComplete:
		slog.Debug("server message", "type", "BindComplete")
	case *pgproto3.ParameterDescription:
		slog.Debug("server message", "type", "ParameterDescription", "params", len(m.ParameterOIDs))
	case *pgproto3.NoData:
		slog.Debug("server message", "type", "NoData")
	default:
		slog.Debug("server message", "type", "unknown", "go_type", slog.Any("msg", msg))
	}
}

// logClientMessageType logs non-query client messages.
func logClientMessageType(msg pgproto3.FrontendMessage) {
	switch m := msg.(type) {
	case *pgproto3.Bind:
		slog.Debug("client message", "type", "Bind", "portal", m.DestinationPortal, "statement", m.PreparedStatement)
	case *pgproto3.Execute:
		slog.Debug("client message", "type", "Execute", "portal", m.Portal, "max_rows", m.MaxRows)
	case *pgproto3.Describe:
		slog.Debug("client message", "type", "Describe", "object_type", string(m.ObjectType), "name", m.Name)
	case *pgproto3.Sync:
		slog.Debug("client message", "type", "Sync")
	case *pgproto3.Terminate:
		slog.Debug("client message", "type", "Terminate")
	case *pgproto3.Close:
		slog.Debug("client message", "type", "Close", "object_type", string(m.ObjectType), "name", m.Name)
	default:
		slog.Debug("client message", "type", "unknown", "go_type", slog.Any("msg", msg))
	}
}

// StartupParams holds parsed PostgreSQL startup message parameters.
type StartupParams struct {
	ProtocolVersion uint32
	User            string
	Database        string
	Application     string
	Options         map[string]string
}

// parseStartupParams extracts parameters from a startup message body.
func parseStartupParams(body []byte) StartupParams {
	params := StartupParams{
		Options: make(map[string]string),
	}

	if len(body) < 4 {
		return params
	}

	params.ProtocolVersion = binary.BigEndian.Uint32(body[:4])

	// Skip protocol version (4 bytes) and parse key=value pairs
	data := body[4:]
	for len(data) > 1 {
		// Find null terminator for key
		keyEnd := 0
		for keyEnd < len(data) && data[keyEnd] != 0 {
			keyEnd++
		}
		if keyEnd >= len(data) {
			break
		}
		key := string(data[:keyEnd])
		if keyEnd+1 >= len(data) {
			break
		}
		data = data[keyEnd+1:]

		// Find null terminator for value
		valEnd := 0
		for valEnd < len(data) && data[valEnd] != 0 {
			valEnd++
		}
		val := string(data[:valEnd])
		if valEnd+1 > len(data) {
			if key != "" {
				params.Options[key] = val
			}
			break
		}
		data = data[valEnd+1:]

		if key != "" {
			params.Options[key] = val
			// Extract common parameters
			switch key {
			case "user":
				params.User = val
			case "database":
				params.Database = val
			case "application_name":
				params.Application = val
			}
		}
	}

	return params
}

// startupParamsMap returns the key-value parameters from a startup message body as a map,
// suitable for use as a structured logging value.
func startupParamsMap(body []byte) map[string]string {
	return parseStartupParams(body).Options
}

// injectApplicationName modifies a startup message body to set or replace the application_name.
// This is used to inject the JWT user's email for audit visibility in the backend.
// The jwtUser is prefixed with "jwt:" to indicate it came from JWT auth.
func injectApplicationName(body []byte, jwtUser string) []byte {
	if len(body) < 4 {
		return body
	}

	// Parse existing params
	params := parseStartupParams(body)

	// Set application_name to JWT user (prefixed for clarity)
	appName := "jwt:" + sanitizeAppNameValue(jwtUser)
	params.Options["application_name"] = appName
	params.Application = appName

	// Rebuild the startup message body (without length prefix)
	// Format: [protocol version (4 bytes)][key\0value\0...]\0

	// Build parameter list
	var paramBytes []byte
	for key, val := range params.Options {
		paramBytes = append(paramBytes, []byte(key)...)
		paramBytes = append(paramBytes, 0)
		paramBytes = append(paramBytes, []byte(val)...)
		paramBytes = append(paramBytes, 0)
	}
	// Add final null terminator
	paramBytes = append(paramBytes, 0)

	// Build body: protocol version + params
	result := make([]byte, 4+len(paramBytes))
	binary.BigEndian.PutUint32(result[:4], params.ProtocolVersion)
	copy(result[4:], paramBytes)

	return result
}

// jwtForwardedStartupParams are the startup parameters a JWT-authenticated
// client may set on the backend session (compared lower-case). search_path
// is dropped as well when masking is on: see replaceStartupCredentials.
var jwtForwardedStartupParams = map[string]bool{
	"user":               true,
	"database":           true,
	"application_name":   true,
	"client_encoding":    true,
	"datestyle":          true,
	"timezone":           true,
	"intervalstyle":      true,
	"extra_float_digits": true,
	"search_path":        true,
}

// sessionParams returns the ordinary session parameters among a client's
// startup parameters (jwtForwardedStartupParams, without user and
// database), keyed by lower-case name. Of two spellings of one name the
// lexically first wins, so the choice does not depend on map order.
func sessionParams(options map[string]string, dropSearchPath bool) map[string]string {
	out := map[string]string{}
	chosen := map[string]string{}
	for key, val := range options {
		lk := strings.ToLower(key)
		if lk == "user" || lk == "database" || !jwtForwardedStartupParams[lk] || (dropSearchPath && lk == "search_path") {
			continue
		}
		if prev, ok := chosen[lk]; ok && prev < key {
			continue
		}
		chosen[lk] = key
		out[lk] = val
	}
	return out
}

// replaceStartupCredentials replaces the user and database in a startup message with backend credentials.
// Also injects the JWT user's email into application_name for audit visibility.
// This is used with JWT auth where clients authenticate with tokens but the proxy connects to the backend with service account credentials.
// dropSearchPath removes a client search_path: masking resolves unqualified
// table names against the default path, so a client path could hide a table from it.
func replaceStartupCredentials(body []byte, backendUser, backendDatabase, jwtEmail string, dropSearchPath bool) []byte {
	if len(body) < 4 {
		return body
	}

	// Parse existing params
	// Note: Caller should have already extracted the database if needed for metadata caching.
	params := parseStartupParams(body)
	originalDatabase := params.Database

	slog.Debug("replaceStartupCredentials",
		"original_user", params.User,
		"original_database", originalDatabase,
		"backend_user", backendUser,
		"backend_database_param", backendDatabase,
	)

	// Replace user with backend service account
	params.Options["user"] = backendUser
	params.User = backendUser

	// Replace database with backend database ONLY if explicitly provided
	// Empty string means "preserve client's database choice"
	if backendDatabase != "" {
		slog.Debug("replacing database",
			"from", originalDatabase,
			"to", backendDatabase,
		)
		params.Options["database"] = backendDatabase
		params.Database = backendDatabase
	} else {
		slog.Debug("preserving database",
			"database", originalDatabase,
			"in_options", params.Options["database"],
		)
		// Explicitly preserve the original database in the Options map
		// (it should already be there from parsing, but make sure)
		if originalDatabase != "" {
			params.Options["database"] = originalDatabase
		}
	}

	// Forward only ordinary session parameters, under their lower-case
	// names. Everything else the client sends (replication, options="-c
	// ...", protocol extensions) would run with the shared service account's
	// rights, so it is dropped. Postgres matches parameter names without
	// case and the last one wins, so a client's APPLICATION_NAME must not
	// travel next to the proxy's application_name.
	forwarded := sessionParams(params.Options, dropSearchPath)
	forwarded["user"] = params.Options["user"]
	if db, ok := params.Options["database"]; ok {
		forwarded["database"] = db
	}
	params.Options = forwarded

	// Set application_name to JWT user (prefixed for audit trail)
	appName := "jwt:" + sanitizeAppNameValue(jwtEmail)
	params.Options["application_name"] = appName
	params.Application = appName

	slog.Debug("replaceStartupCredentials result",
		"final_user", params.User,
		"final_database", params.Options["database"],
	)

	// Rebuild the startup message body
	var paramBytes []byte
	for key, val := range params.Options {
		paramBytes = append(paramBytes, []byte(key)...)
		paramBytes = append(paramBytes, 0)
		paramBytes = append(paramBytes, []byte(val)...)
		paramBytes = append(paramBytes, 0)
	}
	paramBytes = append(paramBytes, 0)

	// Build body: protocol version + params
	result := make([]byte, 4+len(paramBytes))
	binary.BigEndian.PutUint32(result[:4], params.ProtocolVersion)
	copy(result[4:], paramBytes)

	return result
}

// buildStartupMessage creates a PostgreSQL startup message from parameters.
func buildStartupMessage(params StartupParams) []byte {
	// Build parameter list
	var paramBytes []byte
	for key, val := range params.Options {
		paramBytes = append(paramBytes, []byte(key)...)
		paramBytes = append(paramBytes, 0)
		paramBytes = append(paramBytes, []byte(val)...)
		paramBytes = append(paramBytes, 0)
	}
	// Add final null terminator
	paramBytes = append(paramBytes, 0)

	// Calculate total length: 4 (length) + 4 (protocol version) + params
	totalLen := 4 + 4 + len(paramBytes)

	// Build message
	msg := make([]byte, totalLen)
	binary.BigEndian.PutUint32(msg[:4], uint32(totalLen)) //nolint:gosec // G115: params come from a startup packet capped at maxStartupPacketLen
	binary.BigEndian.PutUint32(msg[4:8], params.ProtocolVersion)
	copy(msg[8:], paramBytes)

	return msg
}

// newErrorID returns a short random id that ties a generic client-facing
// error to the detailed server-side log line carrying the same error_id.
func newErrorID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(b)
}

// errorReference is the client-facing detail for an internal error: it names
// the error_id to quote to an operator and nothing else, so backend
// addresses, service-account names and auth details stay in the server log.
func errorReference(id string) string {
	return "Internal error, reference " + id + ". Contact your DBA with this reference."
}

// createStartupFailedResponse is sent when the proxy cannot complete the
// backend side of a client's startup. SQLSTATE 08006 (connection_failure)
// lets drivers treat it as retryable rather than as a bad password.
func createStartupFailedResponse(id string) []byte {
	errResp := &pgproto3.ErrorResponse{
		Severity:            "FATAL",
		SeverityUnlocalized: "FATAL",
		Code:                "08006",
		Message:             "could not establish database session",
		Detail:              errorReference(id),
		Routine:             "sqlengineer",
	}
	encoded := encodeMessage(errResp)
	return encoded
}

// createAuthErrorResponse creates a PostgreSQL error response for authentication failures.
func createAuthErrorResponse(message, detail string) []byte {
	errResp := &pgproto3.ErrorResponse{
		Severity:            "FATAL",
		SeverityUnlocalized: "FATAL",
		Code:                "28P01", // invalid_password
		Message:             message,
		Detail:              detail,
		Routine:             "auth",
	}
	encoded := encodeMessage(errResp)
	return encoded
}

// createConnLimitErrorResponse refuses a connection because a limit is
// reached, with SQLSTATE 53300 (too_many_connections) as Postgres itself
// uses, so clients and monitoring do not read it as a failed login.
func createConnLimitErrorResponse(message, detail string) []byte {
	return encodeMessage(&pgproto3.ErrorResponse{
		Severity:            "FATAL",
		SeverityUnlocalized: "FATAL",
		Code:                "53300", // too_many_connections
		Message:             message,
		Detail:              detail,
		Routine:             "connlimit",
	})
}

// parseErrorFields parses PostgreSQL ErrorResponse fields from the message body.
// Returns a formatted error string with severity, code, and message.
// PostgreSQL error format: sequence of <field-type><null-terminated-string> ending with 0x00
// Common field types: S=Severity, C=Code, M=Message, D=Detail, H=Hint
func parseErrorFields(body []byte) string {
	var severity, code, message, detail string

	for i := 0; i < len(body); {
		if body[i] == 0 {
			break // End of fields marker
		}

		fieldType := body[i]
		i++

		// Find null terminator for this field's value
		end := i
		for end < len(body) && body[end] != 0 {
			end++
		}

		if end > len(body) {
			break
		}

		value := string(body[i:end])
		i = end + 1

		switch fieldType {
		case 'S':
			severity = value
		case 'C':
			code = value
		case 'M':
			message = value
		case 'D':
			detail = value
		}
	}

	// Format error message
	result := message
	if code != "" {
		result = fmt.Sprintf("[%s] %s", code, message)
	}
	if severity != "" {
		result = fmt.Sprintf("%s: %s", severity, result)
	}
	if detail != "" {
		result += " (Detail: " + detail + ")"
	}

	return result
}

// isValidDatabaseName validates that a database name is safe to use.
// PostgreSQL database names must be valid identifiers: alphanumeric, underscore, max 63 chars.
// This prevents SQL injection and other security issues.
func isValidDatabaseName(name string) bool {
	if name == "" || len(name) > 63 {
		return false
	}

	// First character must be letter or underscore
	firstChar := name[0]
	if (firstChar < 'a' || firstChar > 'z') &&
		(firstChar < 'A' || firstChar > 'Z') &&
		firstChar != '_' {
		return false
	}

	// Remaining characters can be alphanumeric, underscore, or dollar sign
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') &&
			(c < 'A' || c > 'Z') &&
			(c < '0' || c > '9') &&
			c != '_' &&
			c != '$' {
			return false
		}
	}

	return true
}
