package client

import (
	"context"

	"github.com/yashikota/passkey-go/authenticator"
	"github.com/yashikota/passkey-go/types"
)

// CTAP2Backend wraps an *authenticator.Authenticator to implement AuthenticatorBackend.
type CTAP2Backend struct {
	auth *authenticator.Authenticator
}

var _ AuthenticatorBackend = (*CTAP2Backend)(nil)

// NewCTAP2Backend creates an AuthenticatorBackend backed by a software CTAP2 authenticator.
func NewCTAP2Backend(auth *authenticator.Authenticator) *CTAP2Backend {
	return &CTAP2Backend{auth: auth}
}

// Authenticator returns the underlying *authenticator.Authenticator.
func (b *CTAP2Backend) Authenticator() *authenticator.Authenticator { return b.auth }

func (b *CTAP2Backend) GetInfo(ctx context.Context) (*BackendInfo, error) {
	info, err := b.auth.GetInfo(ctx)
	if err != nil {
		return nil, err
	}
	return &BackendInfo{
		SupportsResidentKey:      info.Options.ResidentKey,
		SupportsUserVerification: info.Options.UserVerification,
		SupportsUserPresence:     info.Options.UserPresence,
		IsPlatformDevice:         info.Options.PlatformDevice,
	}, nil
}

func (b *CTAP2Backend) MakeCredential(ctx context.Context, params RegistrationParams) (*RegistrationResult, error) {
	rpID := params.RPID
	req := types.MakeCredentialRequest{
		ClientDataHash:   params.ClientDataHash,
		RP:               types.PublicKeyCredentialRpEntity{ID: &rpID, Name: params.RPName},
		User:             params.User,
		PubKeyCredParams: params.PubKeyCredParams,
		ExcludeList:      params.ExcludeList,
		Extensions:       params.Extensions,
		Options: types.MakeCredentialOptions{
			ResidentKey:      params.ResidentKey,
			UserPresence:     params.UserPresence,
			UserVerification: params.UserVerification,
		},
	}
	resp, err := b.auth.MakeCredential(ctx, req)
	if err != nil {
		return nil, err
	}
	return &RegistrationResult{
		CredentialID:             resp.CredentialID,
		PublicKey:                resp.PublicKey,
		AuthenticatorData:        resp.AuthenticatorData,
		Format:                   resp.Format,
		AttestationStatement:     resp.AttestationStatement,
		UnsignedExtensionOutputs: resp.UnsignedExtensionOutputs,
	}, nil
}

func (b *CTAP2Backend) GetAssertion(ctx context.Context, params AuthenticationParams) (*AuthenticationResult, error) {
	req := types.GetAssertionRequest{
		RPID:           params.RPID,
		ClientDataHash: params.ClientDataHash,
		AllowList:      params.AllowList,
		Extensions:     params.Extensions,
		Options: types.GetAssertionOptions{
			UserPresence:     params.UserPresence,
			UserVerification: params.UserVerification,
		},
	}
	resp, err := b.auth.GetAssertion(ctx, req)
	if err != nil {
		return nil, err
	}
	var credID types.Bytes
	var userHandle types.Bytes
	if resp.Credential != nil {
		credID = resp.Credential.ID
	}
	if resp.User != nil {
		userHandle = resp.User.ID
	}
	return &AuthenticationResult{
		CredentialID:             credID,
		AuthenticatorData:        resp.AuthenticatorData,
		Signature:                resp.Signature,
		UserHandle:               userHandle,
		UnsignedExtensionOutputs: resp.UnsignedExtensionOutputs,
	}, nil
}

func (b *CTAP2Backend) Transports() []types.AuthenticatorTransport {
	return b.auth.Transports()
}
