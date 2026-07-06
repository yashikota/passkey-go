package types

type PublicKeyCredentialType string

const PublicKeyCredentialTypePublicKey PublicKeyCredentialType = "public-key"

type COSEAlgorithmIdentifier int

const (
	COSEAlgES256  COSEAlgorithmIdentifier = -7
	COSEAlgEdDSA  COSEAlgorithmIdentifier = -8
	COSEAlgRS256  COSEAlgorithmIdentifier = -257
)

type AuthenticatorTransport string

const (
	AuthenticatorTransportUSB      AuthenticatorTransport = "usb"
	AuthenticatorTransportNFC      AuthenticatorTransport = "nfc"
	AuthenticatorTransportBLE      AuthenticatorTransport = "ble"
	AuthenticatorTransportInternal AuthenticatorTransport = "internal"
	AuthenticatorTransportHybrid   AuthenticatorTransport = "hybrid"
)

type AuthenticatorAttachment string

const (
	AuthenticatorAttachmentPlatform      AuthenticatorAttachment = "platform"
	AuthenticatorAttachmentCrossPlatform AuthenticatorAttachment = "cross-platform"
)

type UserVerificationRequirement string

const (
	UserVerificationRequired    UserVerificationRequirement = "required"
	UserVerificationPreferred   UserVerificationRequirement = "preferred"
	UserVerificationDiscouraged UserVerificationRequirement = "discouraged"
)

type ResidentKeyRequirement string

const (
	ResidentKeyRequired    ResidentKeyRequirement = "required"
	ResidentKeyPreferred   ResidentKeyRequirement = "preferred"
	ResidentKeyDiscouraged ResidentKeyRequirement = "discouraged"
)

type AttestationConveyancePreference string

const (
	AttestationNone       AttestationConveyancePreference = "none"
	AttestationIndirect   AttestationConveyancePreference = "indirect"
	AttestationDirect     AttestationConveyancePreference = "direct"
	AttestationEnterprise AttestationConveyancePreference = "enterprise"
)

type CredentialMediationRequirement string

const (
	CredentialMediationSilent      CredentialMediationRequirement = "silent"
	CredentialMediationOptional    CredentialMediationRequirement = "optional"
	CredentialMediationConditional CredentialMediationRequirement = "conditional"
	CredentialMediationRequired    CredentialMediationRequirement = "required"
)

type PublicKeyCredentialHint string

const (
	PublicKeyCredentialHintSecurityKey  PublicKeyCredentialHint = "security-key"
	PublicKeyCredentialHintClientDevice PublicKeyCredentialHint = "client-device"
	PublicKeyCredentialHintHybrid       PublicKeyCredentialHint = "hybrid"
)

type AttestationStatementFormatIdentifier string

const (
	AttestationFormatPacked           AttestationStatementFormatIdentifier = "packed"
	AttestationFormatTPM              AttestationStatementFormatIdentifier = "tpm"
	AttestationFormatAndroidKey       AttestationStatementFormatIdentifier = "android-key"
	AttestationFormatAndroidSafetyNet AttestationStatementFormatIdentifier = "android-safetynet"
	AttestationFormatFIDOU2F          AttestationStatementFormatIdentifier = "fido-u2f"
	AttestationFormatApple            AttestationStatementFormatIdentifier = "apple"
	AttestationFormatNone             AttestationStatementFormatIdentifier = "none"
)

type PublicKeyCredentialRpEntity struct {
	ID   *string `json:"id,omitempty"`
	Name string  `json:"name"`
}

type PublicKeyCredentialUserEntity struct {
	ID          Bytes  `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

type PublicKeyCredentialParameters struct {
	Type PublicKeyCredentialType `json:"type"`
	Alg  COSEAlgorithmIdentifier `json:"alg"`
}

type PublicKeyCredentialDescriptor struct {
	Type       PublicKeyCredentialType  `json:"type"`
	ID         Bytes                    `json:"id"`
	Transports []AuthenticatorTransport `json:"transports,omitempty"`
}

type AuthenticatorSelectionCriteria struct {
	AuthenticatorAttachment *AuthenticatorAttachment     `json:"authenticatorAttachment,omitempty"`
	ResidentKey             *ResidentKeyRequirement      `json:"residentKey,omitempty"`
	RequireResidentKey      bool                         `json:"requireResidentKey,omitempty"`
	UserVerification        *UserVerificationRequirement `json:"userVerification,omitempty"`
}

type CredentialCreationOptions struct {
	PublicKey PublicKeyCredentialCreationOptions `json:"publicKey"`
}

type PublicKeyCredentialCreationOptions struct {
	RP                     PublicKeyCredentialRpEntity            `json:"rp"`
	User                   PublicKeyCredentialUserEntity          `json:"user"`
	Challenge              Bytes                                  `json:"challenge"`
	PubKeyCredParams       []PublicKeyCredentialParameters        `json:"pubKeyCredParams"`
	Timeout                *uint32                                `json:"timeout,omitempty"`
	ExcludeCredentials     []PublicKeyCredentialDescriptor        `json:"excludeCredentials,omitempty"`
	AuthenticatorSelection *AuthenticatorSelectionCriteria        `json:"authenticatorSelection,omitempty"`
	Hints                  []PublicKeyCredentialHint              `json:"hints,omitempty"`
	Attestation            AttestationConveyancePreference        `json:"attestation,omitempty"`
	AttestationFormats     []AttestationStatementFormatIdentifier `json:"attestationFormats,omitempty"`
	Extensions             *AuthenticationExtensionsClientInputs  `json:"extensions,omitempty"`
}

type CredentialRequestOptions struct {
	PublicKey PublicKeyCredentialRequestOptions `json:"publicKey"`
}

type PublicKeyCredentialRequestOptions struct {
	Challenge          Bytes                                  `json:"challenge"`
	Timeout            *uint32                                `json:"timeout,omitempty"`
	RPID               *string                                `json:"rpId,omitempty"`
	AllowCredentials   []PublicKeyCredentialDescriptor        `json:"allowCredentials,omitempty"`
	UserVerification   UserVerificationRequirement            `json:"userVerification,omitempty"`
	Hints              []PublicKeyCredentialHint              `json:"hints,omitempty"`
	Attestation        AttestationConveyancePreference        `json:"attestation,omitempty"`
	AttestationFormats []AttestationStatementFormatIdentifier `json:"attestationFormats,omitempty"`
	Extensions         *AuthenticationExtensionsClientInputs  `json:"extensions,omitempty"`
}

type ClientData struct {
	Type        string         `json:"type"`
	Challenge   Bytes          `json:"challenge"`
	Origin      string         `json:"origin"`
	CrossOrigin bool           `json:"crossOrigin,omitempty"`
	Extra       map[string]any `json:"-"`
}

type AuthenticatorAttestationResponse struct {
	ClientDataJSON     Bytes                    `json:"clientDataJSON"`
	AttestationObject  Bytes                    `json:"attestationObject"`
	AuthenticatorData  Bytes                    `json:"authenticatorData,omitempty"`
	PublicKey          Bytes                    `json:"publicKey,omitempty"`
	PublicKeyAlgorithm COSEAlgorithmIdentifier  `json:"publicKeyAlgorithm,omitempty"`
	Transports         []AuthenticatorTransport `json:"transports,omitempty"`
}

type CreatedPublicKeyCredential struct {
	ID                      string                                `json:"id"`
	RawID                   Bytes                                 `json:"rawId"`
	Type                    PublicKeyCredentialType               `json:"type"`
	Response                AuthenticatorAttestationResponse      `json:"response"`
	AuthenticatorAttachment *AuthenticatorAttachment              `json:"authenticatorAttachment,omitempty"`
	ClientExtensionResults  AuthenticationExtensionsClientOutputs `json:"clientExtensionResults,omitempty"`
}

type AuthenticatorAssertionResponse struct {
	ClientDataJSON    Bytes `json:"clientDataJSON"`
	AuthenticatorData Bytes `json:"authenticatorData"`
	Signature         Bytes `json:"signature"`
	UserHandle        Bytes `json:"userHandle,omitempty"`
	AttestationObject Bytes `json:"attestationObject,omitempty"`
}

type AuthenticatedPublicKeyCredential struct {
	ID                      string                                `json:"id"`
	RawID                   Bytes                                 `json:"rawId"`
	Type                    PublicKeyCredentialType               `json:"type"`
	Response                AuthenticatorAssertionResponse        `json:"response"`
	AuthenticatorAttachment *AuthenticatorAttachment              `json:"authenticatorAttachment,omitempty"`
	ClientExtensionResults  AuthenticationExtensionsClientOutputs `json:"clientExtensionResults,omitempty"`
}

type AuthenticationExtensionsClientInputs struct {
	CredProps        *bool                              `json:"credProps,omitempty"`
	PRF              *AuthenticationExtensionsPRFInputs `json:"prf,omitempty"`
	PRFAlreadyHashed *AuthenticationExtensionsPRFInputs `json:"prfAlreadyHashed,omitempty"`
}

type AuthenticationExtensionsClientOutputs struct {
	CredProps *CredentialPropertiesOutput         `json:"credProps,omitempty"`
	PRF       *AuthenticationExtensionsPRFOutputs `json:"prf,omitempty"`
}

type CredentialPropertiesOutput struct {
	RK *bool `json:"rk,omitempty"`
}

type AuthenticationExtensionsPRFValues struct {
	First  Bytes `json:"first"`
	Second Bytes `json:"second,omitempty"`
}

type AuthenticationExtensionsPRFInputs struct {
	Eval             *AuthenticationExtensionsPRFValues           `json:"eval,omitempty"`
	EvalByCredential map[string]AuthenticationExtensionsPRFValues `json:"evalByCredential,omitempty"`
}

type AuthenticationExtensionsPRFOutputs struct {
	Enabled *bool                              `json:"enabled,omitempty"`
	Results *AuthenticationExtensionsPRFValues `json:"results,omitempty"`
}

type WellKnown struct {
	Origins []string `json:"origins"`
}
