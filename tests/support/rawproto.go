package support

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// RawMessage is a copy of one backend message received on a raw session.
// pgproto3 reuses its buffers between Receive calls, so only the parts the
// steps check are kept.
type RawMessage struct {
	Type string // e.g. "ErrorResponse", "ReadyForQuery", "DataRow"
	Text string // ErrorResponse message, or DataRow values joined by "|"
}

func (m RawMessage) String() string {
	if m.Text == "" {
		return m.Type
	}
	return m.Type + "(" + m.Text + ")"
}

// rawSession is a protocol-level connection through the proxy: it lets a
// scenario send messages database/sql never sends (FunctionCall, a pipelined
// Parse/Bind/Execute batch) and see every backend message in order.
type rawSession struct {
	conn     net.Conn
	frontend *pgproto3.Frontend
}

// OpenRawSession connects to the proxy with pgconn, which handles startup and
// authentication, and then takes over the connection at the protocol level.
func (tc *TestContext) OpenRawSession() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dsn := fmt.Sprintf("postgres://testuser:testpass@127.0.0.1:%d/testdb?sslmode=disable", tc.proxyPort)
	pc, err := pgconn.Connect(ctx, dsn)
	if err != nil {
		return fmt.Errorf("raw session: connect through proxy: %w", err)
	}
	hc, err := pc.Hijack()
	if err != nil {
		return fmt.Errorf("raw session: hijack: %w", err)
	}
	tc.raw = &rawSession{conn: hc.Conn, frontend: hc.Frontend}
	return nil
}

// CloseRawSession closes the raw session, if any.
func (tc *TestContext) CloseRawSession() {
	if tc.raw == nil {
		return
	}
	tc.raw.frontend.Send(&pgproto3.Terminate{})
	_ = tc.raw.frontend.Flush()
	_ = tc.raw.conn.Close()
	tc.raw = nil
}

// RawSend sends msgs on the raw session in one write.
func (tc *TestContext) RawSend(msgs ...pgproto3.FrontendMessage) error {
	if tc.raw == nil {
		return errors.New("no raw session open")
	}
	for _, m := range msgs {
		tc.raw.frontend.Send(m)
	}
	return tc.raw.frontend.Flush()
}

// RawReceiveUntilReady reads backend messages up to and including the next
// ReadyForQuery.
func (tc *TestContext) RawReceiveUntilReady(timeout time.Duration) ([]RawMessage, error) {
	if tc.raw == nil {
		return nil, errors.New("no raw session open")
	}
	_ = tc.raw.conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = tc.raw.conn.SetReadDeadline(time.Time{}) }()

	var got []RawMessage
	for {
		msg, err := tc.raw.frontend.Receive()
		if err != nil {
			return got, fmt.Errorf("raw session: receive after %v: %w", got, err)
		}
		rm := RawMessage{Type: strings.TrimPrefix(fmt.Sprintf("%T", msg), "*pgproto3.")}
		switch m := msg.(type) {
		case *pgproto3.ErrorResponse:
			rm.Text = m.Message
		case *pgproto3.DataRow:
			vals := make([]string, len(m.Values))
			for i, v := range m.Values {
				vals[i] = string(v)
			}
			rm.Text = strings.Join(vals, "|")
		case *pgproto3.ParameterStatus, *pgproto3.NoticeResponse:
			continue // asynchronous; not part of any reply sequence the steps check
		}
		got = append(got, rm)
		if _, ok := msg.(*pgproto3.ReadyForQuery); ok {
			return got, nil
		}
	}
}

// FastDBExec runs a statement directly on the fast node, bypassing the proxy.
func (tc *TestContext) FastDBExec(query string, args ...interface{}) error {
	if tc.fastDB == nil {
		return errors.New("fast database not connected")
	}
	_, err := tc.fastDB.ExecContext(context.Background(), query, args...)
	return err
}

// FastDBTableExists reports whether public.<name> exists on the fast node.
func (tc *TestContext) FastDBTableExists(name string) (bool, error) {
	if tc.fastDB == nil {
		return false, errors.New("fast database not connected")
	}
	var exists bool
	err := tc.fastDB.QueryRowContext(context.Background(), "SELECT to_regclass('public.' || quote_ident($1)) IS NOT NULL", name).Scan(&exists)
	return exists, err
}
