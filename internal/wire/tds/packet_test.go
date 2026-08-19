package tds

import (
	"bytes"
	"io"
	"testing"
)

func TestPacketRoundTrip(t *testing.T) {
	in := &Packet{
		Type:    PacketSQLBatch,
		Status:  StatusEOM,
		SPID:    52,
		Seq:     1,
		Payload: []byte("SELECT 1"),
	}
	var buf bytes.Buffer
	if err := WritePacket(&buf, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadPacket(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != in.Type || out.Status != in.Status || out.SPID != in.SPID || out.Seq != in.Seq {
		t.Errorf("header mismatch: %+v vs %+v", out, in)
	}
	if !bytes.Equal(out.Payload, in.Payload) {
		t.Errorf("payload mismatch: %q vs %q", out.Payload, in.Payload)
	}
	if !out.EOM() {
		t.Error("EOM bit lost")
	}
}

func TestReadPacketRejectsBadLengths(t *testing.T) {
	// Length shorter than header
	short := []byte{0x01, 0x01, 0x00, 0x04, 0, 0, 0, 0}
	if _, err := ReadPacket(bytes.NewReader(short)); err == nil {
		t.Error("expected error for short length")
	}
	// Truncated payload
	trunc := []byte{0x01, 0x01, 0x00, 0x10, 0, 0, 0, 0, 'x'}
	if _, err := ReadPacket(bytes.NewReader(trunc)); err != io.ErrUnexpectedEOF {
		t.Errorf("expected ErrUnexpectedEOF, got %v", err)
	}
}

func TestPacketNames(t *testing.T) {
	if PacketName(PacketPrelogin) != "Prelogin" || PacketName(0xFF) != "Unknown(0xff)" {
		t.Error("naming broken")
	}
}
