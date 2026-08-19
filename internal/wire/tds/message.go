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

// PRELOGIN option tokens and ENCRYPTION values (MS-TDS §2.2.6.5).
const (
	preloginOptionEncryption byte = 0x01
	preloginTerminator       byte = 0xFF

	// EncryptNotSup declares no encryption support.
	EncryptNotSup byte = 0x02
	// EncryptStrict is the TDS 8.0 strict-encryption marker.
	EncryptStrict byte = 0x04
)

// SetPreloginEncryption rewrites the ENCRYPTION option inside a
// PRELOGIN payload in place. Returns false if the option is absent or
// the payload is malformed. Used by the strict-TLS path to translate
// between a TDS 8.0 client (inside the terminated tunnel) and a
// backend negotiating classic 7.x PRELOGIN encryption.
func SetPreloginEncryption(payload []byte, value byte) bool {
	i := 0
	for i+5 <= len(payload) {
		token := payload[i]
		if token == preloginTerminator {
			return false
		}
		offset := int(payload[i+1])<<8 | int(payload[i+2])
		length := int(payload[i+3])<<8 | int(payload[i+4])
		if token == preloginOptionEncryption {
			if length < 1 || offset+1 > len(payload) {
				return false
			}
			payload[offset] = value
			return true
		}
		i += 5
	}
	return false
}

// TDS version constants as they appear in the LOGIN7 TDSVersion field.
const (
	VerTDS74 uint32 = 0x74000004
	VerTDS80 uint32 = 0x08000000
)

// DowngradeLogin7Version rewrites the TDSVersion field of a LOGIN7
// payload from 8.0 to 7.4 in place. A strict-mode (TDS 8.0) client
// inside the terminated tunnel declares 8.0; a 7.x backend refuses it,
// so the frontend presents the login as 7.4. Returns true if a
// downgrade was applied.
func DowngradeLogin7Version(payload []byte) bool {
	// LOGIN7 fixed header: Length uint32 LE, then TDSVersion uint32 LE.
	if len(payload) < 8 {
		return false
	}
	ver := binary.LittleEndian.Uint32(payload[4:8])
	if ver != VerTDS80 {
		return false
	}
	binary.LittleEndian.PutUint32(payload[4:8], VerTDS74)
	return true
}
