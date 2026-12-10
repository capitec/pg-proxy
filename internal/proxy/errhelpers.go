package proxy

import (
	"encoding/json"
	"log/slog"
	"net"
)

// writeBestEffort sends a final message (an error response, a Terminate, an
// SSL refusal) to a peer on a path that ends or fails on its own if the write
// does: the caller is about to close the connection, or its next read on it
// reports the broken connection. The error is only worth a Debug line.
func writeBestEffort(conn net.Conn, msg []byte) {
	if _, err := conn.Write(msg); err != nil {
		slog.Debug("best-effort write failed", "error", err)
	}
}

// noteDeadlineErr takes the result of a Set*Deadline call. On a net.Conn they
// fail only once the connection is closed, and the next read or write on it
// then fails and is handled there, so the error needs no action of its own.
func noteDeadlineErr(err error) {
	if err != nil {
		slog.Debug("setting connection deadline failed", "error", err)
	}
}

// encodeMessage encodes a pgproto3 message built by the proxy. Encode fails
// only when a body exceeds the protocol's length limit, which the proxy's own
// messages never approach; it then returns nil, as Encode does, so the caller
// sends nothing rather than a truncated message.
func encodeMessage(m interface{ Encode([]byte) ([]byte, error) }) []byte {
	b, err := m.Encode(nil)
	if err != nil {
		slog.Error("encoding protocol message failed", "error", err)
		return nil
	}
	return b
}

// loadConnContext returns the audit context stored for clientConn, if any.
func (p *Proxy) loadConnContext(clientConn net.Conn) (*connContext, bool) {
	v, ok := p.connContexts.Load(clientConn)
	if !ok {
		return nil, false
	}
	cc, ok := v.(*connContext)
	return cc, ok
}

// The json* helpers read a pg_query JSON parse tree. pg_query omits fields
// that hold their zero value, so an absent field and one of another shape
// both read as the zero value, which is what the tree walkers want.

func jsonObject(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return m
}

func jsonArray(v any) []any {
	a, ok := v.([]any)
	if !ok {
		return nil
	}
	return a
}

func jsonString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

// jsonInt reads a number decoded with json.Decoder.UseNumber.
func jsonInt(v any) int64 {
	n, ok := v.(json.Number)
	if !ok {
		return 0
	}
	i, err := n.Int64()
	if err != nil {
		return 0
	}
	return i
}
