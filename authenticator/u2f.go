package authenticator

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/yashikota/passkey-go/types"
)

func (a *Authenticator) HandleU2FRequest(ctx context.Context, raw []byte, handle []byte) (types.Bytes, error) {
	req, err := types.ParseU2FRequest(raw)
	if err != nil {
		return nil, err
	}
	switch payload := req.Data.(type) {
	case types.U2FRegisterRequest:
		resp, err := a.RegisterU2F(ctx, payload, handle)
		if err != nil {
			return nil, err
		}
		return resp.Bytes(), nil
	case types.U2FAuthenticationRequest:
		if payload.Parameter == types.U2FCheckOnly {
			return nil, types.NewCTAP2Error(types.CTAP2ErrUserPresenceRequired, "u2f check-only requires user presence")
		}
		resp, err := a.AuthenticateU2F(ctx, payload, 0, types.FlagUserPresent)
		if err != nil {
			return nil, err
		}
		return resp.Bytes(), nil
	case types.U2FVersionRequest:
		return types.U2FVersionResponse(), nil
	default:
		return nil, errors.New("unsupported u2f payload")
	}
}

func (a *Authenticator) RegisterU2F(ctx context.Context, request types.U2FRegisterRequest, handle []byte) (*types.U2FRegisterResponse, error) {
	key, privateDER, cosePublic, err := types.GenerateP256Key()
	if err != nil {
		return nil, err
	}
	pub := types.U2FPublicKey{}
	copy(pub.X[:], key.PublicKey.X.FillBytes(make([]byte, 32)))
	copy(pub.Y[:], key.PublicKey.Y.FillBytes(make([]byte, 32)))
	target := []byte{0x00}
	target = append(target, request.Application[:]...)
	target = append(target, request.Challenge[:]...)
	target = append(target, handle...)
	target = append(target, pub.Bytes()...)
	signature, err := types.SignES256(key, target)
	if err != nil {
		return nil, err
	}
	resp := &types.U2FRegisterResponse{
		PublicKey: pub,
		KeyHandle: types.CloneBytes(handle),
		Signature: signature,
	}
	rpID := base64.RawURLEncoding.EncodeToString(request.Application[:])
	passkey := &types.Passkey{
		CredentialID: types.CloneBytes(handle),
		RPID:         rpID,
		User:         types.PublicKeyCredentialUserEntity{ID: types.CloneBytes(handle)},
		PublicKey:    cosePublic,
		PrivateKey:   privateDER,
		SignCount:    0,
	}
	if err := a.store.SaveCredential(ctx, passkey); err != nil {
		return nil, err
	}
	return resp, nil
}

func (a *Authenticator) AuthenticateU2F(ctx context.Context, request types.U2FAuthenticationRequest, counter uint32, userPresence types.AuthenticatorDataFlag) (*types.U2FAuthenticationResponse, error) {
	rpID := base64.RawURLEncoding.EncodeToString(request.Application[:])
	credentials, err := a.store.FindCredentials(ctx, rpID, []types.PublicKeyCredentialDescriptor{{
		Type: types.PublicKeyCredentialTypePublicKey,
		ID:   request.KeyHandle,
	}})
	if err != nil {
		return nil, err
	}
	if len(credentials) == 0 {
		return nil, types.NewCTAP2Error(types.CTAP2ErrNoCredentials, "u2f credential not found")
	}
	key, err := types.ParseP256PrivateKey(credentials[0].PrivateKey)
	if err != nil {
		return nil, err
	}
	target := append([]byte{}, request.Application[:]...)
	target = append(target, byte(userPresence))
	target = append(target, byte(counter>>24), byte(counter>>16), byte(counter>>8), byte(counter))
	target = append(target, request.Challenge[:]...)
	signature, err := types.SignES256(key, target)
	if err != nil {
		return nil, err
	}
	return &types.U2FAuthenticationResponse{
		UserPresence: userPresence,
		Counter:      counter,
		Signature:    signature,
	}, nil
}
