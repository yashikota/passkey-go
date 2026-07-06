package types

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

type AAGUID [16]byte

func EmptyAAGUID() AAGUID { return AAGUID{} }

type AuthenticatorDataFlag byte

const (
	FlagUserPresent            AuthenticatorDataFlag = 0x01
	FlagUserVerified           AuthenticatorDataFlag = 0x04
	FlagAttestedCredentialData AuthenticatorDataFlag = 0x40
	FlagExtensionDataIncluded  AuthenticatorDataFlag = 0x80
)

type AuthenticatorData struct {
	RPIDHash               [32]byte
	Flags                  AuthenticatorDataFlag
	SignCount              uint32
	AttestedCredentialData *AttestedCredentialData
	Extensions             []byte
}

type AttestedCredentialData struct {
	AAGUID              AAGUID
	CredentialID        Bytes
	CredentialPublicKey Bytes
}

func NewAuthenticatorData(rpID string, flags AuthenticatorDataFlag, signCount uint32) AuthenticatorData {
	return AuthenticatorData{RPIDHash: sha256.Sum256([]byte(rpID)), Flags: flags, SignCount: signCount}
}

func (a AuthenticatorData) Bytes() Bytes {
	out := make([]byte, 0, 37)
	out = append(out, a.RPIDHash[:]...)
	out = append(out, byte(a.Flags))
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], a.SignCount)
	out = append(out, count[:]...)
	if a.AttestedCredentialData != nil {
		out = append(out, a.AttestedCredentialData.AAGUID[:]...)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(a.AttestedCredentialData.CredentialID)))
		out = append(out, l[:]...)
		out = append(out, a.AttestedCredentialData.CredentialID...)
		out = append(out, a.AttestedCredentialData.CredentialPublicKey...)
	}
	out = append(out, a.Extensions...)
	return out
}

type MakeCredentialRequest struct {
	ClientDataHash   Bytes
	RP               PublicKeyCredentialRpEntity
	User             PublicKeyCredentialUserEntity
	PubKeyCredParams []PublicKeyCredentialParameters
	ExcludeList      []PublicKeyCredentialDescriptor
	Options          MakeCredentialOptions
	Extensions       *MakeCredentialExtensionInputs
	PinAuth          Bytes
	PinProtocol      *uint8
}

type MakeCredentialOptions struct {
	ResidentKey      bool
	UserPresence     bool
	UserVerification bool
}

type MakeCredentialResponse struct {
	Format                   string
	AuthenticatorData        Bytes
	AttestationStatement     map[string]any
	EnterpriseAttestation    *bool
	LargeBlobKey             Bytes
	CredentialID             Bytes
	PublicKey                Bytes
	UnsignedExtensionOutputs *MakeCredentialUnsignedExtensionOutputs
}

type GetAssertionRequest struct {
	RPID           string
	ClientDataHash Bytes
	AllowList      []PublicKeyCredentialDescriptor
	Options        GetAssertionOptions
	Extensions     *GetAssertionExtensionInputs
	PinAuth        Bytes
	PinProtocol    *uint8
}

type GetAssertionOptions struct {
	UserPresence     bool
	UserVerification bool
}

type GetAssertionResponse struct {
	Credential               *PublicKeyCredentialDescriptor
	AuthenticatorData        Bytes
	Signature                Bytes
	User                     *PublicKeyCredentialUserEntity
	NumberOfCredentials      *uint32
	UserSelected             *bool
	LargeBlobKey             Bytes
	UnsignedExtensionOutputs *GetAssertionUnsignedExtensionOutputs
}

type GetInfoResponse struct {
	Versions                         []string
	Extensions                       []GetInfoExtension
	AAGUID                           AAGUID
	Options                          GetInfoOptions
	MaxMsgSize                       *uint64
	PinProtocols                     []uint8
	Transports                       []AuthenticatorTransport
	Algorithms                       []PublicKeyCredentialParameters
	MaxSerializedLargeBlobArray      *uint32
	ForcePINChange                   *bool
	MinPINLength                     *uint32
	FirmwareVersion                  *uint32
	MaxCredBlobLength                *uint32
	MaxRPIDsForSetMinPINLength       *uint32
	PreferredPlatformUVAttempts      *uint32
	UVModality                       *uint32
	RemainingDiscoverableCredentials *uint32
	VendorPrototypeConfigCommands    []uint32
	AttestationFormats               []string
	UVCountSinceLastPINEntry         *uint32
	LongTouchForReset                *bool
	EncIdentifier                    Bytes
	TransportsForReset               []AuthenticatorTransport
	PINComplexityPolicy              *bool
	PINComplexityPolicyURL           Bytes
	MaxPINLength                     *uint32
}

type GetInfoVersion string

const (
	GetInfoVersionU2F_V2  GetInfoVersion = "U2F_V2"
	GetInfoVersionFIDO2_0 GetInfoVersion = "FIDO_2_0"
	GetInfoVersionFIDO2_1 GetInfoVersion = "FIDO_2_1"
)

type GetInfoExtension string

const (
	GetInfoExtensionHmacSecret               GetInfoExtension = "hmac-secret"
	GetInfoExtensionHmacSecretMakeCredential GetInfoExtension = "hmac-secret-mc"
	GetInfoExtensionPRF                      GetInfoExtension = "prf"
)

type GetInfoOptions struct {
	PlatformDevice                 bool  `json:"plat,omitempty"`
	ResidentKey                    bool  `json:"rk,omitempty"`
	UserPresence                   bool  `json:"up,omitempty"`
	UserVerification               bool  `json:"uv,omitempty"`
	ClientPIN                      bool  `json:"clientPin,omitempty"`
	PinUVAuthToken                 *bool `json:"pinUvAuthToken,omitempty"`
	NoMCGAPermissionsWithClientPIN *bool `json:"noMcGaPermissionsWithClientPin,omitempty"`
	LargeBlobs                     *bool `json:"largeBlobs,omitempty"`
	EnterpriseAttestation          *bool `json:"ep,omitempty"`
	BioEnroll                      *bool `json:"bioEnroll,omitempty"`
	UserVerificationMgmtPreview    *bool `json:"userVerificationMgmtPreview,omitempty"`
	UVBioEnroll                    *bool `json:"uvBioEnroll,omitempty"`
	AuthenticatorConfig            *bool `json:"authnrCfg,omitempty"`
	UVAuthenticatorConfig          *bool `json:"uvAcfg,omitempty"`
	CredentialMgmt                 bool  `json:"credentialMgmtPreview,omitempty"`
	CredMgmt                       *bool `json:"credMgmt,omitempty"`
	SetMinPINLength                *bool `json:"setMinPINLength,omitempty"`
	MakeCredentialUVNotRequired    *bool `json:"makeCredUvNotRqd,omitempty"`
	AlwaysRequireUserVerification  *bool `json:"alwaysUv,omitempty"`
}

type Passkey struct {
	CredentialID Bytes
	RPID         string
	User         PublicKeyCredentialUserEntity
	PublicKey    Bytes
	PrivateKey   Bytes
	Algorithm    COSEAlgorithmIdentifier
	SignCount    uint32
	Discoverable bool
	Transports   []AuthenticatorTransport
	Extensions   CredentialExtensions
}

type MakeCredentialExtensionInputs struct {
	HmacSecret   *bool                   `json:"hmac-secret,omitempty"`
	HmacSecretMC *HmacGetSecretInput     `json:"hmac-secret-mc,omitempty"`
	PRF          *AuthenticatorPRFInputs `json:"prf,omitempty"`
}

func (e *MakeCredentialExtensionInputs) HasContents() bool {
	return e != nil && (e.HmacSecret != nil || e.HmacSecretMC != nil || e.PRF != nil)
}

type MakeCredentialSignedExtensionOutputs struct {
	HmacSecret Bytes `json:"hmac-secret,omitempty"`
}

type MakeCredentialUnsignedExtensionOutputs struct {
	PRF *AuthenticatorPRFMakeOutputs `json:"prf,omitempty"`
}

type GetAssertionExtensionInputs struct {
	HmacSecret *HmacGetSecretInput     `json:"hmac-secret,omitempty"`
	PRF        *AuthenticatorPRFInputs `json:"prf,omitempty"`
}

func (e *GetAssertionExtensionInputs) HasContents() bool {
	return e != nil && (e.HmacSecret != nil || e.PRF != nil)
}

type GetAssertionSignedExtensionOutputs struct {
	HmacSecret Bytes `json:"hmac-secret,omitempty"`
}

type GetAssertionUnsignedExtensionOutputs struct {
	PRF *AuthenticatorPRFGetOutputs `json:"prf,omitempty"`
}

func ParseAuthenticatorData(data []byte) (AuthenticatorData, error) {
	var out AuthenticatorData
	if len(data) < 37 {
		return out, errors.New("authenticator data too short")
	}
	copy(out.RPIDHash[:], data[:32])
	out.Flags = AuthenticatorDataFlag(data[32])
	out.SignCount = binary.BigEndian.Uint32(data[33:37])
	rest := data[37:]
	if out.Flags&FlagAttestedCredentialData != 0 {
		acd, n, err := ParseAttestedCredentialData(rest)
		if err != nil {
			return out, err
		}
		out.AttestedCredentialData = &acd
		rest = rest[n:]
	}
	if len(rest) > 0 {
		out.Extensions = CloneBytes(rest)
	}
	return out, nil
}

func ParseAttestedCredentialData(data []byte) (AttestedCredentialData, int, error) {
	var out AttestedCredentialData
	if len(data) < 18 {
		return out, 0, errors.New("attested credential data too short")
	}
	copy(out.AAGUID[:], data[:16])
	idLen := int(binary.BigEndian.Uint16(data[16:18]))
	if len(data) < 18+idLen {
		return out, 0, errors.New("attested credential id truncated")
	}
	out.CredentialID = CloneBytes(data[18 : 18+idLen])
	keyStart := 18 + idLen
	keyLen, err := cborItemLength(data[keyStart:])
	if err != nil {
		return out, 0, err
	}
	if len(data) < keyStart+keyLen {
		return out, 0, errors.New("credential public key truncated")
	}
	out.CredentialPublicKey = CloneBytes(data[keyStart : keyStart+keyLen])
	return out, keyStart + keyLen, nil
}

func cborItemLength(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, errors.New("empty cbor item")
	}
	return cborItemLengthAt(data, 0)
}

func cborItemLengthAt(data []byte, offset int) (int, error) {
	if offset >= len(data) {
		return 0, errors.New("cbor item truncated")
	}
	major := data[offset] >> 5
	n, header, err := cborReadArgument(data[offset:])
	if err != nil {
		return 0, err
	}
	total := header
	switch major {
	case 0, 1, 7:
		return total, nil
	case 2, 3:
		total += int(n)
		if offset+total > len(data) {
			return 0, errors.New("cbor bytes/text truncated")
		}
		return total, nil
	case 4:
		for i := 0; i < int(n); i++ {
			l, err := cborItemLengthAt(data, offset+total)
			if err != nil {
				return 0, err
			}
			total += l
		}
		return total, nil
	case 5:
		for i := 0; i < int(n)*2; i++ {
			l, err := cborItemLengthAt(data, offset+total)
			if err != nil {
				return 0, err
			}
			total += l
		}
		return total, nil
	default:
		return 0, errors.New("unsupported cbor major type")
	}
}

func cborReadArgument(data []byte) (uint64, int, error) {
	if len(data) == 0 {
		return 0, 0, errors.New("empty cbor item")
	}
	additional := data[0] & 0x1f
	switch {
	case additional < 24:
		return uint64(additional), 1, nil
	case additional == 24:
		if len(data) < 2 {
			return 0, 0, errors.New("cbor uint8 truncated")
		}
		return uint64(data[1]), 2, nil
	case additional == 25:
		if len(data) < 3 {
			return 0, 0, errors.New("cbor uint16 truncated")
		}
		return uint64(binary.BigEndian.Uint16(data[1:3])), 3, nil
	case additional == 26:
		if len(data) < 5 {
			return 0, 0, errors.New("cbor uint32 truncated")
		}
		return uint64(binary.BigEndian.Uint32(data[1:5])), 5, nil
	case additional == 27:
		if len(data) < 9 {
			return 0, 0, errors.New("cbor uint64 truncated")
		}
		return binary.BigEndian.Uint64(data[1:9]), 9, nil
	default:
		return 0, 0, errors.New("unsupported cbor additional information")
	}
}
