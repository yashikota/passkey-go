package transports

import (
	"bytes"
	"testing"
)

func TestHIDMessageRoundTripAcrossContinuationPackets(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, 200)
	msg, err := NewHIDMessage(0x01020304, HIDCommandCbor, payload)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHIDChannelHandler()
	var got *HIDMessage
	for _, packet := range msg.Packets() {
		got, err = handler.HandlePacket(packet[:])
		if err != nil {
			t.Fatal(err)
		}
	}
	if got == nil {
		t.Fatal("message did not complete")
	}
	if got.ChannelID != msg.ChannelID || got.Command != msg.Command || !bytes.Equal(got.Payload, payload) {
		t.Fatalf("round trip mismatch: %#v", got)
	}
}

func TestHIDCommandAndErrorParsing(t *testing.T) {
	if HIDBroadcastCID != 0xffffffff {
		t.Fatalf("unexpected broadcast cid: %#x", HIDBroadcastCID)
	}
	if HIDCommandCbor.EncodedByte() != 0x90 {
		t.Fatalf("unexpected encoded command: %#x", HIDCommandCbor.EncodedByte())
	}
	command, ok := ParseHIDCommand(0x90)
	if !ok || command != HIDCommandCbor {
		t.Fatalf("unexpected command parse: %v %v", command, ok)
	}
	if _, ok := ParseHIDCommand(0x99); ok {
		t.Fatal("expected unknown command to fail")
	}
	code, ok := ParseHIDErrorCode(0x0b)
	if !ok || code != HIDErrInvalidChannel {
		t.Fatalf("unexpected error parse: %v %v", code, ok)
	}
}
