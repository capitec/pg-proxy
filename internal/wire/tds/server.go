package tds

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"pgproxy/internal/pipeline"
)

// Decider evaluates one SQL batch and returns a verdict. Wired to
// pipeline.Decide in production; fakes in tests.
type Decider func(ctx context.Context, sql string) pipeline.Verdict

// Server is the TDS frontend. Milestone 3: SQLBatch messages are
// assembled, their SQL extracted, and submitted to the decision
// pipeline; rejected batches never reach the backend and the client
// receives a native ERROR token with the reason and suggested fix.
// All other packet types relay untouched (login sequence, RPC and
// transaction manager interception land in a later milestone).
//
// Encryption: PRELOGIN is relayed untouched; this milestone targets
// unencrypted dev loops (sqlcmd -N disable). TLS termination is
// scheduled with TDS 8.0 strict-encryption support.
type Server struct {
	ListenAddr  string
	BackendAddr string

	// Decide is optional; when nil every batch passes (pure relay).
	Decide Decider

	// TLSConfig enables TDS 8.0 strict termination: clients that open
	// with a TLS ClientHello are terminated here (ALPN tds/8.0) and
	// speak plain TDS inside the tunnel. Legacy 7.x clients bypass it.
	TLSConfig *tls.Config

	// DialTimeout bounds the backend dial. Zero means 10s.
	DialTimeout time.Duration

	listener net.Listener
	wg       sync.WaitGroup
}

// ListenAndServe accepts connections until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	l, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return fmt.Errorf("tds: listen %s: %w", s.ListenAddr, err)
	}
	s.listener = l
	slog.Info("TDS frontend listening", "addr", s.ListenAddr, "backend", s.BackendAddr,
		"interception", s.Decide != nil)

	go func() {
		<-ctx.Done()
		l.Close()
	}()

	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.wg.Wait()
				return nil
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(ctx, conn)
		}()
	}
}

type session struct {
	clientConn  net.Conn
	backendConn net.Conn
	clientMu    sync.Mutex // sole guard for client-bound writes
	client      string
	strict      bool // client is inside a terminated TDS 8.0 TLS tunnel
}

func (sess *session) writeClient(b []byte) error {
	sess.clientMu.Lock()
	defer sess.clientMu.Unlock()
	_, err := sess.clientConn.Write(b)
	return err
}

func (sess *session) writeClientPacket(p *Packet) error {
	sess.clientMu.Lock()
	defer sess.clientMu.Unlock()
	return WritePacket(sess.clientConn, p)
}

func (s *Server) handleConn(ctx context.Context, rawConn net.Conn) {
	defer rawConn.Close()

	clientConn, strict, err := maybeTerminateTLS(rawConn, s.TLSConfig)
	if err != nil {
		slog.Error("TDS client TLS setup failed", "client", rawConn.RemoteAddr().String(), "strict", strict, "error", err)
		return
	}
	defer clientConn.Close()
	sess := &session{clientConn: clientConn, client: rawConn.RemoteAddr().String(), strict: strict}
	slog.Info("TDS client connected", "client", sess.client, "strict_tls", strict)

	timeout := s.DialTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	backendConn, err := net.DialTimeout("tcp", s.BackendAddr, timeout)
	if err != nil {
		slog.Error("TDS backend dial failed", "backend", s.BackendAddr, "error", err)
		return
	}
	sess.backendConn = backendConn
	defer backendConn.Close()

	done := make(chan struct{})
	var once sync.Once
	closeAll := func() {
		once.Do(func() {
			close(done)
			clientConn.Close()
			backendConn.Close()
		})
	}
	defer closeAll()

	// In strict mode the PRELOGIN exchange is translated synchronously
	// before the relay loops start: the tunnel already provides
	// encryption, so the backend is told NOT_SUP and the client is told
	// STRICT.
	if sess.strict {
		if err := s.preloginExchange(sess); err != nil {
			slog.Error("TDS strict prelogin exchange failed", "client", sess.client, "error", err)
			return
		}
	}

	// client -> backend: packet-aware, with SQLBatch interception.
	go func() {
		defer closeAll()
		s.clientLoop(ctx, sess)
	}()

	// backend -> client: raw byte stream (responses are not inspected).
	buf := make([]byte, 32*1024)
	for {
		n, err := backendConn.Read(buf)
		if n > 0 {
			if werr := sess.writeClient(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if err != io.EOF {
				slog.Debug("TDS backend read ended", "error", err)
			}
			return
		}
	}
}

// preloginExchange relays one PRELOGIN round-trip, rewriting the
// ENCRYPTION option in both directions for a strict-TLS session.
func (s *Server) preloginExchange(sess *session) error {
	pkt, err := ReadPacket(sess.clientConn)
	if err != nil {
		return fmt.Errorf("read client prelogin: %w", err)
	}
	if pkt.Type == PacketPrelogin {
		if !SetPreloginEncryption(pkt.Payload, EncryptNotSup) {
			slog.Warn("TDS strict: client PRELOGIN has no encryption option")
		}
	}
	if err := WritePacket(sess.backendConn, pkt); err != nil {
		return fmt.Errorf("forward prelogin: %w", err)
	}
	resp, err := ReadPacket(sess.backendConn)
	if err != nil {
		return fmt.Errorf("read backend prelogin response: %w", err)
	}
	if resp.Type == PacketTabular || resp.Type == PacketPrelogin {
		SetPreloginEncryption(resp.Payload, EncryptStrict)
	}
	return sess.writeClientPacket(resp)
}

func (s *Server) clientLoop(ctx context.Context, sess *session) {
	var batch []*Packet // accumulating SQLBatch packets until EOM
	for {
		pkt, err := ReadPacket(sess.clientConn)
		if err != nil {
			if err != io.EOF {
				slog.Debug("TDS client read ended", "client", sess.client, "error", err)
			}
			return
		}
		slog.Debug("TDS client packet",
			"client", sess.client,
			"type", PacketName(pkt.Type),
			"len", len(pkt.Payload),
			"eom", pkt.EOM(),
		)

		if sess.strict && pkt.Type == PacketLogin7 {
			if DowngradeLogin7Version(pkt.Payload) {
				slog.Debug("TDS strict: LOGIN7 version presented to backend as 7.4", "client", sess.client)
			}
		}

		intercept := s.Decide != nil && pkt.Type == PacketSQLBatch
		if !intercept {
			if err := WritePacket(sess.backendConn, pkt); err != nil {
				slog.Debug("TDS backend write failed", "error", err)
				return
			}
			continue
		}

		batch = append(batch, pkt)
		if !pkt.EOM() {
			continue
		}
		msg := &Message{Type: PacketSQLBatch, Packets: batch}
		batch = nil
		if err := s.handleBatch(ctx, sess, msg); err != nil {
			return
		}
	}
}

func (s *Server) handleBatch(ctx context.Context, sess *session, msg *Message) error {
	sql, err := SQLFromBatch(msg.Payload())
	if err != nil {
		// Malformed by our reading; fail open and let the backend judge.
		slog.Warn("TDS batch parse failed, relaying unjudged", "error", err)
		return relayAll(sess.backendConn, msg.Packets)
	}

	v := s.Decide(ctx, sql)
	if v.Approved {
		slog.Debug("TDS batch approved", "reason", v.Reason)
		return relayAll(sess.backendConn, msg.Packets)
	}

	slog.Warn("TDS batch blocked", "client", sess.client, "reason", v.Reason)
	msgText := "Query blocked by SQL Engineer: " + v.Reason
	if v.Details != "" {
		msgText += "\n" + v.Details
	}
	if v.SuggestedFix != "" {
		msgText += "\nFix: " + v.SuggestedFix
	}
	spid := msg.Packets[0].SPID
	return sess.writeClientPacket(ErrorResponsePacket(spid, msgText))
}

func relayAll(w io.Writer, pkts []*Packet) error {
	for _, p := range pkts {
		if err := WritePacket(w, p); err != nil {
			return err
		}
	}
	return nil
}
