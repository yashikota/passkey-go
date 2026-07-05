package types

import "testing"

func TestMakeCredentialRequestCBORRoundTrip(t *testing.T) {
	rpID := "example.com"
	enable := true
	protocol := uint8(1)
	req := MakeCredentialRequest{
		ClientDataHash: bytesOf(32, 1),
		RP:             PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
		User:           PublicKeyCredentialUserEntity{ID: []byte("user"), Name: "user", DisplayName: "User"},
		PubKeyCredParams: []PublicKeyCredentialParameters{{
			Type: PublicKeyCredentialTypePublicKey,
			Alg:  COSEAlgES256,
		}},
		ExcludeList: []PublicKeyCredentialDescriptor{{
			Type: PublicKeyCredentialTypePublicKey,
			ID:   []byte("existing"),
		}},
		Options: MakeCredentialOptions{ResidentKey: true, UserPresence: true, UserVerification: true},
		Extensions: &MakeCredentialExtensionInputs{
			HmacSecret: &enable,
			HmacSecretMC: &HmacGetSecretInput{
				SaltEnc:           []byte("encrypted-salt"),
				SaltAuth:          []byte("salt-auth"),
				PinUVAuthProtocol: &protocol,
			},
			PRF: &AuthenticatorPRFInputs{
				Eval: &AuthenticatorPRFValues{First: array32(7)},
			},
		},
		PinAuth:     []byte("0123456789abcdef"),
		PinProtocol: &protocol,
	}
	encoded, err := req.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseMakeCredentialRequestCBOR(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.RP.ID == nil || *decoded.RP.ID != rpID || !decoded.Options.ResidentKey || decoded.Extensions == nil || decoded.Extensions.PRF == nil || decoded.Extensions.HmacSecretMC == nil || string(decoded.PinAuth) != string(req.PinAuth) || decoded.PinProtocol == nil || *decoded.PinProtocol != protocol {
		t.Fatalf("decoded mismatch: %#v", decoded)
	}
}

func TestGetAssertionRequestCBORRoundTrip(t *testing.T) {
	protocol := uint8(1)
	req := GetAssertionRequest{
		RPID:           "example.com",
		ClientDataHash: bytesOf(32, 2),
		AllowList: []PublicKeyCredentialDescriptor{{
			Type: PublicKeyCredentialTypePublicKey,
			ID:   []byte("credential"),
		}},
		Options: GetAssertionOptions{UserPresence: true, UserVerification: true},
		Extensions: &GetAssertionExtensionInputs{
			PRF: &AuthenticatorPRFInputs{
				Eval: &AuthenticatorPRFValues{First: array32(9)},
			},
		},
		PinAuth:     []byte("fedcba9876543210"),
		PinProtocol: &protocol,
	}
	encoded, err := req.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseGetAssertionRequestCBOR(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.RPID != req.RPID || !decoded.Options.UserVerification || decoded.Extensions == nil || decoded.Extensions.PRF == nil || string(decoded.PinAuth) != string(req.PinAuth) || decoded.PinProtocol == nil || *decoded.PinProtocol != protocol {
		t.Fatalf("decoded mismatch: %#v", decoded)
	}
}

func TestMakeCredentialResponseCBORRoundTrip(t *testing.T) {
	epAtt := false
	authData := NewAuthenticatorData("example.com", FlagUserPresent|FlagAttestedCredentialData, 1)
	authData.AttestedCredentialData = &AttestedCredentialData{
		AAGUID:              EmptyAAGUID(),
		CredentialID:        []byte("credential"),
		CredentialPublicKey: mustPublicKey(t),
	}
	results := AuthenticatorPRFValues{First: array32(4)}
	resp := MakeCredentialResponse{
		Format:                "none",
		AuthenticatorData:     authData.Bytes(),
		AttestationStatement:  map[string]any{},
		EnterpriseAttestation: &epAtt,
		LargeBlobKey:          []byte("large-blob-key"),
		UnsignedExtensionOutputs: &MakeCredentialUnsignedExtensionOutputs{
			PRF: &AuthenticatorPRFMakeOutputs{Enabled: true, Results: &results},
		},
	}
	encoded, err := resp.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseMakeCredentialResponseCBOR(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Format != "none" || string(decoded.CredentialID) != "credential" || decoded.UnsignedExtensionOutputs == nil || decoded.EnterpriseAttestation == nil || *decoded.EnterpriseAttestation || string(decoded.LargeBlobKey) != "large-blob-key" {
		t.Fatalf("decoded mismatch: %#v", decoded)
	}
}

func TestGetAssertionResponseCBORRoundTrip(t *testing.T) {
	n := uint32(2)
	resp := GetAssertionResponse{
		Credential:          &PublicKeyCredentialDescriptor{Type: PublicKeyCredentialTypePublicKey, ID: []byte("credential")},
		AuthenticatorData:   NewAuthenticatorData("example.com", FlagUserPresent, 2).Bytes(),
		Signature:           []byte("signature"),
		User:                &PublicKeyCredentialUserEntity{ID: []byte("user"), Name: "user", DisplayName: "User"},
		NumberOfCredentials: &n,
		UnsignedExtensionOutputs: &GetAssertionUnsignedExtensionOutputs{
			PRF: &AuthenticatorPRFGetOutputs{Results: AuthenticatorPRFValues{First: array32(8)}},
		},
	}
	encoded, err := resp.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseGetAssertionResponseCBOR(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Credential == nil || string(decoded.Credential.ID) != "credential" || decoded.UnsignedExtensionOutputs == nil {
		t.Fatalf("decoded mismatch: %#v", decoded)
	}
}

func TestGetInfoResponseCBORRoundTrip(t *testing.T) {
	maxMsgSize := uint64(2048)
	minPINLength := uint32(6)
	forcePINChange := true
	pinUVAuthToken := true
	resp := GetInfoResponse{
		Versions:   []string{string(GetInfoVersionFIDO2_1)},
		Extensions: []GetInfoExtension{GetInfoExtensionHmacSecret, GetInfoExtensionPRF},
		AAGUID:     EmptyAAGUID(),
		Options: GetInfoOptions{
			PlatformDevice:   true,
			ResidentKey:      true,
			UserPresence:     true,
			UserVerification: true,
			PinUVAuthToken:   &pinUVAuthToken,
		},
		MaxMsgSize:         &maxMsgSize,
		PinProtocols:       []uint8{1, 2},
		Transports:         []AuthenticatorTransport{AuthenticatorTransportInternal, AuthenticatorTransportHybrid},
		Algorithms:         []PublicKeyCredentialParameters{{Type: PublicKeyCredentialTypePublicKey, Alg: COSEAlgES256}},
		ForcePINChange:     &forcePINChange,
		MinPINLength:       &minPINLength,
		AttestationFormats: []string{"none"},
	}
	encoded, err := resp.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseGetInfoResponseCBOR(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Versions) != 1 || !decoded.Options.ResidentKey || len(decoded.Transports) != 2 || decoded.MaxMsgSize == nil || *decoded.MaxMsgSize != maxMsgSize || len(decoded.PinProtocols) != 2 || len(decoded.Algorithms) != 1 || decoded.ForcePINChange == nil || !*decoded.ForcePINChange || decoded.MinPINLength == nil || *decoded.MinPINLength != minPINLength || decoded.Options.PinUVAuthToken == nil || !*decoded.Options.PinUVAuthToken || len(decoded.AttestationFormats) != 1 {
		t.Fatalf("decoded mismatch: %#v", decoded)
	}
}

func bytesOf(n int, v byte) Bytes {
	out := make([]byte, n)
	for i := range out {
		out[i] = v
	}
	return out
}

func array32(v byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = v
	}
	return out
}

func mustPublicKey(t *testing.T) Bytes {
	t.Helper()
	_, _, publicKey, err := GenerateP256Key()
	if err != nil {
		t.Fatal(err)
	}
	return publicKey
}
