package tds

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

// Server is the milestone-2 TDS passthrough frontend: it accepts SQL
// Server client connections, relays whole TDS packets to the backend,
// and streams backend responses straight back to the client.
//
// Encryption: this milestone relays the PRELOGIN exchange untouched, so
// client and backend negotiate directly. Clients must connect with
// encryption disabled (sqlcmd -N disable); if the peers negotiate TLS
// the relay still works (bytes are bytes) but packet logging stops
// making sense and milestone-3 interception will require the proxy to
// terminate TLS itself (TDS 8.0 strict encryption is the planned path).
type Server struct {
	ListenAddr  string
	BackendAddr string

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
	slog.Info("TDS passthrough listening", "addr", s.ListenAddr, "backend", s.BackendAddr)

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

func (s *Server) handleConn(ctx context.Context, clientConn net.Conn) {
	defer clientConn.Close()
	client := clientConn.RemoteAddr().String()
	slog.Info("TDS client connected", "client", client)

	timeout := s.DialTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	backendConn, err := net.DialTimeout("tcp", s.BackendAddr, timeout)
	if err != nil {
		slog.Error("TDS backend dial failed", "backend", s.BackendAddr, "error", err)
		return
	}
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

	// client -> backend: packet-aware relay. Reading whole packets here
	// establishes the message-boundary layer that milestone 3 uses to
	// intercept SQLBatch/RPC.
	go func() {
		defer closeAll()
		for {
			pkt, err := ReadPacket(clientConn)
			if err != nil {
				if err != io.EOF {
					slog.Debug("TDS client read ended", "client", client, "error", err)
				}
				return
			}
			slog.Debug("TDS client packet",
				"client", client,
				"type", PacketName(pkt.Type),
				"len", len(pkt.Payload),
				"eom", pkt.EOM(),
			)
			if err := WritePacket(backendConn, pkt); err != nil {
				slog.Debug("TDS backend write failed", "error", err)
				return
			}
		}
	}()

	// backend -> client: raw byte stream. Server responses are not
	// inspected in passthrough mode.
	buf := make([]byte, 32*1024)
	for {
		n, err := backendConn.Read(buf)
		if n > 0 {
			if _, werr := clientConn.Write(buf[:n]); werr != nil {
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
