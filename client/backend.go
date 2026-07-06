package client

import (
	"context"

	"github.com/yashikota/passkey-go/types"
)

// AuthenticatorBackend is the interface the Client uses to interact with
// any authenticator implementation (software CTAP2, platform biometric, hardware key).
type AuthenticatorBackend interface {
	GetInfo(ctx context.Context) (*BackendInfo, error)
	MakeCredential(ctx context.Context, params RegistrationParams) (*RegistrationResult, error)
	GetAssertion(ctx context.Context, params AuthenticationParams) (*AuthenticationResult, error)
	Transports() []types.AuthenticatorTransport
}

// BackendInfo describes capabilities of the authenticator backend.
type BackendInfo struct {
	SupportsResidentKey      bool
	SupportsUserVerification bool
	SupportsUserPresence     bool
	IsPlatformDevice         bool
}

// RegistrationParams contains all information needed to create a credential.
// Both ClientDataJSON (pre-built) and ClientDataHash are provided so backends
// can choose which to use.
type RegistrationParams struct {
	RPID             string
	RPName           string
	User             types.PublicKeyCredentialUserEntity
	Challenge        types.Bytes
	Origin           string
	ClientDataJSON   types.Bytes
	ClientDataHash   types.Bytes
	PubKeyCredParams []types.PublicKeyCredentialParameters
	ExcludeList      []types.PublicKeyCredentialDescriptor
	ResidentKey      bool
	UserPresence     bool
	UserVerification bool
	Extensions       *types.MakeCredentialExtensionInputs
}

// RegistrationResult contains the authenticator's response to a registration ceremony.
// If ClientDataJSON is non-nil, the Client uses it instead of its own.
type RegistrationResult struct {
	CredentialID             types.Bytes
	PublicKey                types.Bytes
	AuthenticatorData        types.Bytes
	ClientDataJSON           types.Bytes
	Format                   string
	AttestationStatement     map[string]any
	UnsignedExtensionOutputs *types.MakeCredentialUnsignedExtensionOutputs
}

// AuthenticationParams contains all information needed to assert a credential.
type AuthenticationParams struct {
	RPID             string
	Challenge        types.Bytes
	Origin           string
	ClientDataJSON   types.Bytes
	ClientDataHash   types.Bytes
	AllowList        []types.PublicKeyCredentialDescriptor
	UserPresence     bool
	UserVerification bool
	Extensions       *types.GetAssertionExtensionInputs
}

// AuthenticationResult contains the authenticator's response to an authentication ceremony.
// If ClientDataJSON is non-nil, the Client uses it instead of its own.
type AuthenticationResult struct {
	CredentialID             types.Bytes
	AuthenticatorData        types.Bytes
	Signature                types.Bytes
	UserHandle               types.Bytes
	ClientDataJSON           types.Bytes
	UnsignedExtensionOutputs *types.GetAssertionUnsignedExtensionOutputs
}
