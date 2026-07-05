package transports

import (
	"context"
	"encoding/binary"
	"errors"
	"io"

	"github.com/yashikota/passkey-go/types"
)

type Device interface {
	Transmit(context.Context, Command) (Response, error)
	Close() error
}

type Command struct {
	Instruction byte
	Payload     types.Bytes
}

type Response struct {
	Status  types.CTAP2StatusCode
	Payload types.Bytes
}

type HIDPacket struct {
	ChannelID uint32
	Command   byte
	Sequence  byte
	Payload   types.Bytes
}

type HIDCommand byte

const (
	HIDCommandPing      HIDCommand = 0x01
	HIDCommandMsg       HIDCommand = 0x03
	HIDCommandLock      HIDCommand = 0x04
	HIDCommandInit      HIDCommand = 0x06
	HIDCommandWink      HIDCommand = 0x08
	HIDCommandCbor      HIDCommand = 0x10
	HIDCommandCancel    HIDCommand = 0x11
	HIDCommandKeepAlive HIDCommand = 0x3b
	HIDCommandErr       HIDCommand = 0x3f
)

type HIDErrorCode byte

const (
	HIDErrInvalidCmd     HIDErrorCode = 0x01
	HIDErrInvalidParam   HIDErrorCode = 0x02
	HIDErrInvalidLen     HIDErrorCode = 0x03
	HIDErrInvalidSeq     HIDErrorCode = 0x04
	HIDErrMsgTimeout     HIDErrorCode = 0x05
	HIDErrChannelBusy    HIDErrorCode = 0x06
	HIDErrLockRequired   HIDErrorCode = 0x0a
	HIDErrInvalidChannel HIDErrorCode = 0x0b
	HIDErrOther          HIDErrorCode = 0x7f
)

const (
	HIDBroadcastCID    uint32 = 0xffffffff
	hidPacketSize             = 64
	hidInitHeaderSize         = 7
	hidContHeaderSize         = 5
	hidInitPayloadSize        = hidPacketSize - hidInitHeaderSize
	hidContPayloadSize        = hidPacketSize - hidContHeaderSize
	hidCommandBit             = 0x80
)

type HIDCapability byte

const (
	HIDCapabilityWink      HIDCapability = 0x01
	HIDCapabilityCBOR      HIDCapability = 0x04
	HIDCapabilityNMSG      HIDCapability = 0x08
	HIDCapabilityBioEnroll HIDCapability = 0x10
)

type HIDKeepAliveStatus byte

const (
	HIDKeepAliveStatusProcessing HIDKeepAliveStatus = 0x01
	HIDKeepAliveStatusUPNeeded   HIDKeepAliveStatus = 0x02
)

func (c HIDCommand) Byte() byte {
	return byte(c)
}

func (c HIDCommand) EncodedByte() byte {
	return byte(c) | hidCommandBit
}

func ParseHIDCommand(v byte) (HIDCommand, bool) {
	command := HIDCommand(v &^ hidCommandBit)
	switch command {
	case HIDCommandPing,
		HIDCommandMsg,
		HIDCommandLock,
		HIDCommandInit,
		HIDCommandWink,
		HIDCommandCbor,
		HIDCommandCancel,
		HIDCommandKeepAlive,
		HIDCommandErr:
		return command, true
	default:
		return 0, false
	}
}

func ParseHIDErrorCode(v byte) (HIDErrorCode, bool) {
	code := HIDErrorCode(v)
	switch code {
	case HIDErrInvalidCmd,
		HIDErrInvalidParam,
		HIDErrInvalidLen,
		HIDErrInvalidSeq,
		HIDErrMsgTimeout,
		HIDErrChannelBusy,
		HIDErrLockRequired,
		HIDErrInvalidChannel,
		HIDErrOther:
		return code, true
	default:
		return 0, false
	}
}

type HIDMessage struct {
	ChannelID  uint32
	Command    HIDCommand
	Sequence   byte
	PayloadLen int
	Payload    types.Bytes
}

func NewHIDMessage(channelID uint32, command HIDCommand, payload []byte) (*HIDMessage, error) {
	if len(payload) > 0xffff {
		return nil, errors.New("hid payload too large")
	}
	rest := len(payload) - hidInitPayloadSize
	if rest > 0 && (rest+hidContPayloadSize-1)/hidContPayloadSize > 128 {
		return nil, errors.New("hid payload requires too many continuation packets")
	}
	return &HIDMessage{
		ChannelID:  channelID,
		Command:    command,
		PayloadLen: len(payload),
		Payload:    types.CloneBytes(payload),
	}, nil
}

func (m *HIDMessage) Packets() [][hidPacketSize]byte {
	var packets [][hidPacketSize]byte
	var first [hidPacketSize]byte
	binary.BigEndian.PutUint32(first[:4], m.ChannelID)
	first[4] = byte(m.Command) | hidCommandBit
	binary.BigEndian.PutUint16(first[5:7], uint16(m.PayloadLen))
	n := copy(first[hidInitHeaderSize:], m.Payload)
	packets = append(packets, first)
	remaining := m.Payload[n:]
	for seq := byte(0); len(remaining) > 0; seq++ {
		var packet [hidPacketSize]byte
		binary.BigEndian.PutUint32(packet[:4], m.ChannelID)
		packet[4] = seq
		n = copy(packet[hidContHeaderSize:], remaining)
		remaining = remaining[n:]
		packets = append(packets, packet)
	}
	return packets
}

func (m *HIDMessage) WritePacketsTo(w io.Writer) error {
	for _, packet := range m.Packets() {
		if _, err := w.Write(packet[:]); err != nil {
			return err
		}
	}
	return nil
}

type HIDChannelHandler struct {
	channels map[uint32]*HIDMessage
}

func NewHIDChannelHandler() *HIDChannelHandler {
	return &HIDChannelHandler{channels: make(map[uint32]*HIDMessage)}
}

func (h *HIDChannelHandler) HandlePacket(packet []byte) (*HIDMessage, error) {
	if len(packet) < hidContHeaderSize {
		return nil, errors.New("hid packet too short")
	}
	channel := binary.BigEndian.Uint32(packet[:4])
	if packet[4]&hidCommandBit != 0 {
		if len(packet) < hidInitHeaderSize {
			return nil, errors.New("hid init packet too short")
		}
		command := HIDCommand(packet[4] &^ hidCommandBit)
		payloadLen := int(binary.BigEndian.Uint16(packet[5:7]))
		dataLen := payloadLen
		if dataLen > hidInitPayloadSize {
			dataLen = hidInitPayloadSize
		}
		msg := &HIDMessage{
			ChannelID:  channel,
			Command:    command,
			PayloadLen: payloadLen,
			Payload:    types.CloneBytes(packet[hidInitHeaderSize : hidInitHeaderSize+dataLen]),
		}
		if len(msg.Payload) == msg.PayloadLen {
			return msg, nil
		}
		h.channels[channel] = msg
		return nil, nil
	}
	msg := h.channels[channel]
	if msg == nil {
		return nil, errors.New("hid continuation without init")
	}
	if packet[4] != msg.Sequence {
		return nil, errors.New("hid continuation out of sequence")
	}
	msg.Sequence++
	remaining := msg.PayloadLen - len(msg.Payload)
	dataLen := remaining
	if dataLen > hidContPayloadSize {
		dataLen = hidContPayloadSize
	}
	msg.Payload = append(msg.Payload, packet[hidContHeaderSize:hidContHeaderSize+dataLen]...)
	if len(msg.Payload) == msg.PayloadLen {
		delete(h.channels, channel)
		return msg, nil
	}
	return nil, nil
}
