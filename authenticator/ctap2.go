package authenticator

import (
	"context"
	"errors"

	"github.com/yashikota/passkey-go/types"
)

type CTAP2Command byte

const (
	CTAP2CommandMakeCredential   CTAP2Command = 0x01
	CTAP2CommandGetAssertion     CTAP2Command = 0x02
	CTAP2CommandGetInfo          CTAP2Command = 0x04
	CTAP2CommandGetNextAssertion CTAP2Command = 0x08
)

func (a *Authenticator) HandleCTAP2CBOR(ctx context.Context, command CTAP2Command, payload []byte) (types.Bytes, error) {
	switch command {
	case CTAP2CommandMakeCredential:
		req, err := types.ParseMakeCredentialRequestCBOR(payload)
		if err != nil {
			return nil, err
		}
		resp, err := a.MakeCredential(ctx, req)
		if err != nil {
			return nil, err
		}
		return resp.MarshalCBOR()
	case CTAP2CommandGetAssertion:
		req, err := types.ParseGetAssertionRequestCBOR(payload)
		if err != nil {
			return nil, err
		}
		resp, err := a.GetAssertion(ctx, req)
		if err != nil {
			return nil, err
		}
		return resp.MarshalCBOR()
	case CTAP2CommandGetInfo:
		resp, err := a.GetInfo(ctx)
		if err != nil {
			return nil, err
		}
		return resp.MarshalCBOR()
	case CTAP2CommandGetNextAssertion:
		resp, err := a.GetNextAssertion(ctx)
		if err != nil {
			return nil, err
		}
		return resp.MarshalCBOR()
	default:
		return nil, errors.New("unsupported ctap2 command")
	}
}
