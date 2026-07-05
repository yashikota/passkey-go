package types

import (
	"encoding/binary"
	"errors"
)

type U2FResponseStatusWords uint16

const (
	U2FNoError                    U2FResponseStatusWords = 0x9000
	U2FTestOfUserPresenceRequired U2FResponseStatusWords = 0x6985
	U2FBadKeyHandle               U2FResponseStatusWords = 0x6a80
	U2FWrongData                  U2FResponseStatusWords = 0x6a80
	U2FWrongLength                U2FResponseStatusWords = 0x6700
	U2FInsNotSupported            U2FResponseStatusWords = 0x6d00
	U2FClaNotSupported            U2FResponseStatusWords = 0x6e00
)

type U2FAuthenticationParameter byte

const (
	U2FCheckOnly               U2FAuthenticationParameter = 0x07
	U2FEnforceUserPresence     U2FAuthenticationParameter = 0x03
	U2FDontEnforceUserPresence U2FAuthenticationParameter = 0x08
)

type U2FRegisterRequest struct {
	Challenge   [32]byte
	Application [32]byte
}

func ParseU2FRegisterRequest(data []byte) (U2FRegisterRequest, error) {
	var req U2FRegisterRequest
	if len(data) != 64 {
		return req, errors.New("u2f register request must be 64 bytes")
	}
	copy(req.Challenge[:], data[:32])
	copy(req.Application[:], data[32:])
	return req, nil
}

type U2FPublicKey struct {
	X [32]byte
	Y [32]byte
}

func (p U2FPublicKey) Bytes() Bytes {
	out := make([]byte, 65)
	out[0] = 0x04
	copy(out[1:33], p.X[:])
	copy(out[33:], p.Y[:])
	return out
}

type U2FRegisterResponse struct {
	PublicKey              U2FPublicKey
	KeyHandle              Bytes
	AttestationCertificate Bytes
	Signature              Bytes
}

func (r U2FRegisterResponse) Bytes() Bytes {
	out := []byte{0x05}
	out = append(out, r.PublicKey.Bytes()...)
	out = append(out, byte(len(r.KeyHandle)))
	out = append(out, r.KeyHandle...)
	out = append(out, r.AttestationCertificate...)
	out = append(out, r.Signature...)
	var status [2]byte
	binary.BigEndian.PutUint16(status[:], uint16(U2FNoError))
	return append(out, status[:]...)
}

type U2FAuthenticationRequest struct {
	Parameter   U2FAuthenticationParameter
	Challenge   [32]byte
	Application [32]byte
	KeyHandle   Bytes
}

func ParseU2FAuthenticationRequest(data []byte, parameter U2FAuthenticationParameter) (U2FAuthenticationRequest, error) {
	var req U2FAuthenticationRequest
	if len(data) < 65 {
		return req, errors.New("u2f authentication request too short")
	}
	copy(req.Challenge[:], data[:32])
	copy(req.Application[:], data[32:64])
	handleLen := int(data[64])
	if len(data) < 65+handleLen {
		return req, errors.New("u2f key handle truncated")
	}
	req.Parameter = parameter
	req.KeyHandle = CloneBytes(data[65 : 65+handleLen])
	return req, nil
}

type U2FAuthenticationResponse struct {
	UserPresence AuthenticatorDataFlag
	Counter      uint32
	Signature    Bytes
}

func (r U2FAuthenticationResponse) Bytes() Bytes {
	out := []byte{byte(r.UserPresence)}
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], r.Counter)
	out = append(out, counter[:]...)
	out = append(out, r.Signature...)
	var status [2]byte
	binary.BigEndian.PutUint16(status[:], uint16(U2FNoError))
	return append(out, status[:]...)
}

type U2FCommand byte

const (
	U2FCommandRegister     U2FCommand = 0x01
	U2FCommandAuthenticate U2FCommand = 0x02
	U2FCommandVersion      U2FCommand = 0x03
)

type U2FRequestPayload interface{ isU2FRequestPayload() }

func (U2FRegisterRequest) isU2FRequestPayload()       {}
func (U2FAuthenticationRequest) isU2FRequestPayload() {}
func (U2FVersionRequest) isU2FRequestPayload()        {}

type U2FVersionRequest struct{}

type U2FRequest struct {
	CLA     byte
	Command U2FCommand
	P1      byte
	DataLen int
	Data    U2FRequestPayload
}

func ParseU2FRequest(data []byte) (U2FRequest, error) {
	if len(data) < 7 {
		return U2FRequest{}, errors.New("u2f request too short")
	}
	if data[0] != 0 {
		return U2FRequest{}, errors.New("u2f cla must be 0")
	}
	cmd := U2FCommand(data[1])
	p1 := data[2]
	l := int(binary.BigEndian.Uint32(data[3:7]))
	if len(data) < 7+l {
		return U2FRequest{}, errors.New("u2f payload truncated")
	}
	payload := data[7 : 7+l]
	req := U2FRequest{CLA: data[0], Command: cmd, P1: p1, DataLen: l}
	switch cmd {
	case U2FCommandRegister:
		v, err := ParseU2FRegisterRequest(payload)
		if err != nil {
			return req, err
		}
		req.Data = v
	case U2FCommandAuthenticate:
		v, err := ParseU2FAuthenticationRequest(payload, U2FAuthenticationParameter(p1))
		if err != nil {
			return req, err
		}
		req.Data = v
	case U2FCommandVersion:
		req.Data = U2FVersionRequest{}
	default:
		return req, errors.New("u2f command not supported")
	}
	return req, nil
}

func U2FVersionResponse() Bytes {
	return append([]byte("U2F_V2"), 0x90, 0x00)
}
