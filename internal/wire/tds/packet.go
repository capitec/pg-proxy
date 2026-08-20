// Package tds implements the server side of the MS-TDS wire protocol
// (the protocol spoken by every SQL Server client: sqlcmd, SSMS, JDBC,
// ODBC, go-mssqldb) as a proxy frontend.
//
// Milestone 2 (docs/multiprotocol-design.md §5): packet-aware
// passthrough. The proxy reads whole TDS packets from the client so the
// message boundary layer exists, relays them to the backend unchanged,
// and streams backend bytes straight back. Interception of SQLBatch/RPC
// builds on this in milestone 3.
//
// References: MS-TDS open specification; go-mssqldb and pytds as
// implementation references; Wireshark's TDS dissector for traces.
package tds

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Packet types (MS-TDS §2.2.3.1.1).
const (
	PacketSQLBatch    byte = 0x01
	PacketOldLogin    byte = 0x02 // pre-7.0 login, refused
	PacketRPC         byte = 0x03
	PacketTabular     byte = 0x04 // server -> client results
	PacketAttention   byte = 0x06
	PacketBulkLoad    byte = 0x07
	PacketFedAuth     byte = 0x08 // federated auth token
	PacketTransaction byte = 0x0E // transaction manager request
	PacketLogin7      byte = 0x10
	PacketSSPI        byte = 0x11
	PacketPrelogin    byte = 0x12
)

// PacketName returns a human-readable name for logging.
func PacketName(t byte) string {
	switch t {
	case PacketSQLBatch:
		return "SQLBatch"
	case PacketOldLogin:
		return "OldLogin"
	case PacketRPC:
		return "RPC"
	case PacketTabular:
		return "TabularResult"
	case PacketAttention:
		return "Attention"
	case PacketBulkLoad:
		return "BulkLoad"
	case PacketFedAuth:
		return "FedAuthToken"
	case PacketTransaction:
		return "TransactionManager"
	case PacketLogin7:
		return "Login7"
	case PacketSSPI:
		return "SSPI"
	case PacketPrelogin:
		return "Prelogin"
	default:
		return fmt.Sprintf("Unknown(0x%02x)", t)
	}
}

// Header status bits (MS-TDS §2.2.3.1.2).
const (
	StatusEOM             byte = 0x01 // end of message
	StatusIgnore          byte = 0x02
	StatusResetConnection byte = 0x08
	StatusResetSkipTran   byte = 0x10
)

// headerLen is the fixed TDS packet header size.
const headerLen = 8

// maxPacketLen bounds a single TDS packet. The negotiated packet size
// is at most 32767 in practice; 1MiB is a defensive ceiling.
const maxPacketLen = 1 << 20

// Packet is one TDS packet: an 8-byte header plus payload.
type Packet struct {
	Type    byte
	Status  byte
	SPID    uint16
	Seq     byte
	Payload []byte
}

// EOM reports whether this packet ends a client message.
func (p *Packet) EOM() bool { return p.Status&StatusEOM != 0 }

// ReadPacket reads exactly one TDS packet from r.
func ReadPacket(r io.Reader) (*Packet, error) {
	var hdr [headerLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint16(hdr[2:4])
	if int(length) < headerLen {
		return nil, fmt.Errorf("tds: packet length %d shorter than header", length)
	}
	if int(length) > maxPacketLen {
		return nil, fmt.Errorf("tds: packet length %d exceeds limit", length)
	}
	payload := make([]byte, int(length)-headerLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return &Packet{
		Type:    hdr[0],
		Status:  hdr[1],
		SPID:    binary.BigEndian.Uint16(hdr[4:6]),
		Seq:     hdr[6],
		Payload: payload,
	}, nil
}

// WritePacket writes one TDS packet to w.
func WritePacket(w io.Writer, p *Packet) error {
	length := headerLen + len(p.Payload)
	if length > maxPacketLen {
		return fmt.Errorf("tds: packet length %d exceeds limit", length)
	}
	var hdr [headerLen]byte
	hdr[0] = p.Type
	hdr[1] = p.Status
	binary.BigEndian.PutUint16(hdr[2:4], uint16(length))
	binary.BigEndian.PutUint16(hdr[4:6], p.SPID)
	hdr[6] = p.Seq
	hdr[7] = 0 // window, unused
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(p.Payload)
	return err
}
