package tds

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// Message is one complete client request: all packets up to and
// including the EOM packet, sharing one packet type.
type Message struct {
	Type    byte
	Packets []*Packet
}

// Payload concatenates the packet payloads.
func (m *Message) Payload() []byte {
	if len(m.Packets) == 1 {
		return m.Packets[0].Payload
	}
	var total int
	for _, p := range m.Packets {
		total += len(p.Payload)
	}
	out := make([]byte, 0, total)
	for _, p := range m.Packets {
		out = append(out, p.Payload...)
	}
	return out
}

// SQLFromBatch extracts the SQL text from a SQLBatch message payload.
//
// Per MS-TDS, a SQLBatch payload in TDS 7.2+ begins with ALL_HEADERS: a
// little-endian uint32 TotalLength (inclusive of itself) followed by
// header structures (transaction descriptor etc.), then the SQL text as
// UTF-16LE. Some legacy clients omit ALL_HEADERS; detect by sanity of
// the length prefix.
func SQLFromBatch(payload []byte) (string, error) {
	if len(payload) == 0 {
		return "", fmt.Errorf("tds: empty SQLBatch payload")
	}
	body := payload
	if len(payload) >= 4 {
		total := binary.LittleEndian.Uint32(payload[:4])
		// A valid ALL_HEADERS block is at least 4 bytes, no larger than
		// the payload, and leaves an even number of bytes of UTF-16 text.
		if total >= 4 && int(total) <= len(payload) && (len(payload)-int(total))%2 == 0 {
			body = payload[total:]
		}
	}
	if len(body)%2 != 0 {
		return "", fmt.Errorf("tds: SQLBatch text has odd byte length %d", len(body))
	}
	u := make([]uint16, len(body)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(body[2*i:])
	}
	return string(utf16.Decode(u)), nil
}

// EncodeUCS2 encodes s as UTF-16LE bytes.
func EncodeUCS2(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[2*i:], c)
	}
	return out
}

// Token identifiers used in server responses.
const (
	tokenError byte = 0xAA
	tokenDone  byte = 0xFD
)

// DONE status flags.
const doneError uint16 = 0x0002

// GuardianErrorNumber is the message number used for proxy rejections.
// User-defined SQL Server error numbers start at 50000.
const GuardianErrorNumber int32 = 50999

// ErrorResponsePacket builds a server->client TabularResult packet
// carrying an ERROR token (severity 16) followed by DONE, which is how
// SQL Server reports a failed batch. Clients (sqlcmd, SSMS, drivers)
// render msgText; the suggested fix travels inside it.
func ErrorResponsePacket(spid uint16, msgText string) *Packet {
	text := EncodeUCS2(msgText)
	server := EncodeUCS2("pgproxy-guardian")

	// ERROR token body (TDS 7.2+): Number int32, State byte, Class byte,
	// MsgText us_varchar, ServerName b_varchar, ProcName b_varchar,
	// LineNumber int32.
	body := make([]byte, 0, 16+len(text)+len(server))
	var n4 [4]byte
	binary.LittleEndian.PutUint32(n4[:], uint32(GuardianErrorNumber))
	body = append(body, n4[:]...)
	body = append(body, 1)  // state
	body = append(body, 16) // class/severity: user error
	var n2 [2]byte
	binary.LittleEndian.PutUint16(n2[:], uint16(len(text)/2)) // char count
	body = append(body, n2[:]...)
	body = append(body, text...)
	body = append(body, byte(len(server)/2)) // b_varchar char count
	body = append(body, server...)
	body = append(body, 0) // proc name: empty
	binary.LittleEndian.PutUint32(n4[:], 0)
	body = append(body, n4[:]...) // line number

	payload := make([]byte, 0, 3+len(body)+13)
	payload = append(payload, tokenError)
	binary.LittleEndian.PutUint16(n2[:], uint16(len(body)))
	payload = append(payload, n2[:]...)
	payload = append(payload, body...)

	// DONE token: Status uint16, CurCmd uint16, RowCount uint64 (7.2+).
	payload = append(payload, tokenDone)
	binary.LittleEndian.PutUint16(n2[:], doneError)
	payload = append(payload, n2[:]...)
	payload = append(payload, 0, 0)                   // CurCmd
	payload = append(payload, 0, 0, 0, 0, 0, 0, 0, 0) // RowCount

	return &Packet{
		Type:    PacketTabular,
		Status:  StatusEOM,
		SPID:    spid,
		Payload: payload,
	}
}
