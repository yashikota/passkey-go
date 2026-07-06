// Package bio provides an AuthenticatorBackend adapter for github.com/yashikota/bio,
// enabling passkey-go's Client to use platform biometric authentication
// (Touch ID / Face ID on macOS, Windows Hello, fprintd+TPM2 on Linux).
package bio

import (
	"context"
	"errors"

	biolib "github.com/yashikota/bio"
	"github.com/yashikota/passkey-go/client"
	"github.com/yashikota/passkey-go/types"
)

// Adapter wraps a bio.Authenticator to implement client.AuthenticatorBackend.
type Adapter struct {
	auth biolib.Authenticator
}

var _ client.AuthenticatorBackend = (*Adapter)(nil)

// New creates an Adapter from a bio.Authenticator.
// Use bio.New() to obtain the platform authenticator.
func New(auth biolib.Authenticator) *Adapter {
	return &Adapter{auth: auth}
}

func (a *Adapter) GetInfo(ctx context.Context) (*client.BackendInfo, error) {
	info, err := a.auth.Available(ctx)
	if err != nil {
		if errors.Is(err, biolib.ErrUnsupportedPlatform) || errors.Is(err, biolib.ErrNotAvailable) {
			return &client.BackendInfo{
				SupportsResidentKey:      false,
				SupportsUserVerification: false,
				SupportsUserPresence:     false,
				IsPlatformDevice:         true,
			}, nil
		}
		return nil, mapError(err)
	}
	return &client.BackendInfo{
		SupportsResidentKey:      false, // bio uses platform-managed storage, not discoverable creds
		SupportsUserVerification: info.Available && info.Enrolled,
		SupportsUserPresence:     info.Available,
		IsPlatformDevice:         true,
	}, nil
}

func (a *Adapter) MakeCredential(ctx context.Context, params client.RegistrationParams) (*client.RegistrationResult, error) {
	opts := biolib.MakeCredentialOptions{
		RP:                 biolib.RelyingParty{ID: params.RPID, Name: params.RPName},
		User:               biolib.User{ID: params.User.ID, Name: params.User.Name, DisplayName: params.User.DisplayName},
		Challenge:          params.Challenge,
		ClientDataJSON:     params.ClientDataJSON,
		PubKeyCredParams:   mapCredParams(params.PubKeyCredParams),
		ExcludeCredentials: mapDescriptors(params.ExcludeList),
		UserVerification:   mapUV(params.UserVerification),
	}
	cred, err := a.auth.MakeCredential(ctx, opts)
	if err != nil {
		return nil, mapError(err)
	}
	return &client.RegistrationResult{
		CredentialID:      cred.ID,
		PublicKey:         cred.PublicKey,
		AuthenticatorData: cred.AuthenticatorData,
		ClientDataJSON:    cred.ClientDataJSON,
		Format:            "none",
		AttestationStatement: map[string]any{},
	}, nil
}

func (a *Adapter) GetAssertion(ctx context.Context, params client.AuthenticationParams) (*client.AuthenticationResult, error) {
	opts := biolib.GetAssertionOptions{
		RPID:             params.RPID,
		Challenge:        params.Challenge,
		ClientDataJSON:   params.ClientDataJSON,
		AllowCredentials: mapDescriptors(params.AllowList),
		UserVerification: mapUV(params.UserVerification),
	}
	assertion, err := a.auth.GetAssertion(ctx, opts)
	if err != nil {
		return nil, mapError(err)
	}
	return &client.AuthenticationResult{
		CredentialID:      assertion.CredentialID,
		AuthenticatorData: assertion.AuthenticatorData,
		Signature:         assertion.Signature,
		UserHandle:        assertion.UserHandle,
		ClientDataJSON:    assertion.ClientDataJSON,
	}, nil
}

func (a *Adapter) Transports() []types.AuthenticatorTransport {
	return []types.AuthenticatorTransport{types.AuthenticatorTransportInternal}
}
