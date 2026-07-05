package types

import (
	"errors"
	"fmt"
)

func (r MakeCredentialRequest) MarshalCBOR() (Bytes, error) {
	pairs := cborMap{
		{key: 0x01, value: r.ClientDataHash},
		{key: 0x02, value: cborTextMap{
			{key: "id", value: derefString(r.RP.ID)},
			{key: "name", value: r.RP.Name},
		}},
		{key: 0x03, value: cborTextMap{
			{key: "id", value: r.User.ID},
			{key: "name", value: r.User.Name},
			{key: "displayName", value: r.User.DisplayName},
		}},
		{key: 0x04, value: publicKeyCredentialParametersCBOR(r.PubKeyCredParams)},
		{key: 0x07, value: optionsCBOR(r.Options.ResidentKey, r.Options.UserPresence, r.Options.UserVerification)},
	}
	if len(r.ExcludeList) > 0 {
		pairs = append(pairs, cborPair{key: 0x05, value: credentialDescriptorsCBOR(r.ExcludeList)})
	}
	if r.Extensions != nil && r.Extensions.HasContents() {
		pairs = append(pairs, cborPair{key: 0x06, value: makeCredentialExtensionsCBOR(r.Extensions)})
	}
	if len(r.PinAuth) > 0 {
		pairs = append(pairs, cborPair{key: 0x08, value: r.PinAuth})
	}
	if r.PinProtocol != nil {
		pairs = append(pairs, cborPair{key: 0x09, value: uint64(*r.PinProtocol)})
	}
	return pairs.bytes(), nil
}

func ParseMakeCredentialRequestCBOR(data []byte) (MakeCredentialRequest, error) {
	root, err := parseCBOR(data)
	if err != nil {
		return MakeCredentialRequest{}, err
	}
	m, ok := root.(map[int64]any)
	if !ok {
		return MakeCredentialRequest{}, errors.New("makeCredential request must be a cbor map")
	}
	var out MakeCredentialRequest
	if v, ok := cborBytes(m[0x01]); ok {
		out.ClientDataHash = CloneBytes(v)
	} else {
		return out, errors.New("makeCredential missing clientDataHash")
	}
	if rp, ok := m[0x02].(map[string]any); ok {
		id, _ := rp["id"].(string)
		name, _ := rp["name"].(string)
		out.RP = PublicKeyCredentialRpEntity{ID: &id, Name: name}
	} else {
		return out, errors.New("makeCredential missing rp")
	}
	if user, ok := m[0x03].(map[string]any); ok {
		id, _ := cborBytes(user["id"])
		name, _ := user["name"].(string)
		displayName, _ := user["displayName"].(string)
		out.User = PublicKeyCredentialUserEntity{ID: CloneBytes(id), Name: name, DisplayName: displayName}
	} else {
		return out, errors.New("makeCredential missing user")
	}
	if params, ok := m[0x04].([]any); ok {
		out.PubKeyCredParams = parseCredentialParameters(params)
	}
	if exclude, ok := m[0x05].([]any); ok {
		out.ExcludeList = parseCredentialDescriptors(exclude)
	}
	if ext, ok := m[0x06].(map[string]any); ok {
		out.Extensions = parseMakeCredentialExtensions(ext)
	}
	if opts, ok := m[0x07].(map[string]any); ok {
		out.Options = parseMakeCredentialOptions(opts)
	} else {
		out.Options = MakeCredentialOptions{UserPresence: true}
	}
	if pinAuth, ok := cborBytes(m[0x08]); ok {
		out.PinAuth = CloneBytes(pinAuth)
	}
	if pinProtocol, ok := cborUint8(m[0x09]); ok {
		out.PinProtocol = &pinProtocol
	}
	return out, nil
}

func (r GetAssertionRequest) MarshalCBOR() (Bytes, error) {
	pairs := cborMap{
		{key: 0x01, value: r.RPID},
		{key: 0x02, value: r.ClientDataHash},
		{key: 0x05, value: optionsCBOR(false, r.Options.UserPresence, r.Options.UserVerification)},
	}
	if len(r.AllowList) > 0 {
		pairs = append(pairs, cborPair{key: 0x03, value: credentialDescriptorsCBOR(r.AllowList)})
	}
	if r.Extensions != nil && r.Extensions.HasContents() {
		pairs = append(pairs, cborPair{key: 0x04, value: getAssertionExtensionsCBOR(r.Extensions)})
	}
	if len(r.PinAuth) > 0 {
		pairs = append(pairs, cborPair{key: 0x06, value: r.PinAuth})
	}
	if r.PinProtocol != nil {
		pairs = append(pairs, cborPair{key: 0x07, value: uint64(*r.PinProtocol)})
	}
	return pairs.bytes(), nil
}

func ParseGetAssertionRequestCBOR(data []byte) (GetAssertionRequest, error) {
	root, err := parseCBOR(data)
	if err != nil {
		return GetAssertionRequest{}, err
	}
	m, ok := root.(map[int64]any)
	if !ok {
		return GetAssertionRequest{}, errors.New("getAssertion request must be a cbor map")
	}
	var out GetAssertionRequest
	if rpID, ok := m[0x01].(string); ok {
		out.RPID = rpID
	} else {
		return out, errors.New("getAssertion missing rpId")
	}
	if v, ok := cborBytes(m[0x02]); ok {
		out.ClientDataHash = CloneBytes(v)
	} else {
		return out, errors.New("getAssertion missing clientDataHash")
	}
	if allow, ok := m[0x03].([]any); ok {
		out.AllowList = parseCredentialDescriptors(allow)
	}
	if ext, ok := m[0x04].(map[string]any); ok {
		out.Extensions = parseGetAssertionExtensions(ext)
	}
	if opts, ok := m[0x05].(map[string]any); ok {
		out.Options = GetAssertionOptions{
			UserPresence:     boolFromMap(opts, "up", true),
			UserVerification: boolFromMap(opts, "uv", false),
		}
	} else {
		out.Options = GetAssertionOptions{UserPresence: true}
	}
	if pinAuth, ok := cborBytes(m[0x06]); ok {
		out.PinAuth = CloneBytes(pinAuth)
	}
	if pinProtocol, ok := cborUint8(m[0x07]); ok {
		out.PinProtocol = &pinProtocol
	}
	return out, nil
}

func (r MakeCredentialResponse) MarshalCBOR() (Bytes, error) {
	pairs := cborMap{
		{key: 0x01, value: r.Format},
		{key: 0x02, value: r.AuthenticatorData},
		{key: 0x03, value: r.AttestationStatement},
	}
	if r.EnterpriseAttestation != nil {
		pairs = append(pairs, cborPair{key: 0x04, value: *r.EnterpriseAttestation})
	}
	if len(r.LargeBlobKey) > 0 {
		pairs = append(pairs, cborPair{key: 0x05, value: r.LargeBlobKey})
	}
	if r.UnsignedExtensionOutputs != nil && r.UnsignedExtensionOutputs.PRF != nil {
		pairs = append(pairs, cborPair{key: 0x06, value: makeCredentialUnsignedOutputsCBOR(r.UnsignedExtensionOutputs)})
	}
	return pairs.bytes(), nil
}

func ParseMakeCredentialResponseCBOR(data []byte) (MakeCredentialResponse, error) {
	root, err := parseCBOR(data)
	if err != nil {
		return MakeCredentialResponse{}, err
	}
	m, ok := root.(map[int64]any)
	if !ok {
		return MakeCredentialResponse{}, errors.New("makeCredential response must be a cbor map")
	}
	var out MakeCredentialResponse
	if fmt, ok := m[0x01].(string); ok {
		out.Format = fmt
	}
	if authData, ok := cborBytes(m[0x02]); ok {
		out.AuthenticatorData = CloneBytes(authData)
		if parsed, err := ParseAuthenticatorData(authData); err == nil && parsed.AttestedCredentialData != nil {
			out.CredentialID = parsed.AttestedCredentialData.CredentialID
			out.PublicKey = parsed.AttestedCredentialData.CredentialPublicKey
		}
	}
	if attStmt, ok := m[0x03].(map[string]any); ok {
		out.AttestationStatement = attStmt
	}
	if epAtt, ok := m[0x04].(bool); ok {
		out.EnterpriseAttestation = &epAtt
	}
	if largeBlobKey, ok := cborBytes(m[0x05]); ok {
		out.LargeBlobKey = CloneBytes(largeBlobKey)
	}
	if unsigned, ok := m[0x06].(map[string]any); ok {
		out.UnsignedExtensionOutputs = parseMakeCredentialUnsignedOutputs(unsigned)
	}
	return out, nil
}

func (r GetAssertionResponse) MarshalCBOR() (Bytes, error) {
	pairs := cborMap{
		{key: 0x02, value: r.AuthenticatorData},
		{key: 0x03, value: r.Signature},
	}
	if r.Credential != nil {
		pairs = append(pairs, cborPair{key: 0x01, value: credentialDescriptorsCBOR([]PublicKeyCredentialDescriptor{*r.Credential})[0]})
	}
	if r.User != nil {
		pairs = append(pairs, cborPair{key: 0x04, value: cborTextMap{
			{key: "id", value: r.User.ID},
			{key: "name", value: r.User.Name},
			{key: "displayName", value: r.User.DisplayName},
		}})
	}
	if r.NumberOfCredentials != nil {
		pairs = append(pairs, cborPair{key: 0x05, value: uint64(*r.NumberOfCredentials)})
	}
	if r.UserSelected != nil {
		pairs = append(pairs, cborPair{key: 0x06, value: *r.UserSelected})
	}
	if len(r.LargeBlobKey) > 0 {
		pairs = append(pairs, cborPair{key: 0x07, value: r.LargeBlobKey})
	}
	if r.UnsignedExtensionOutputs != nil && r.UnsignedExtensionOutputs.PRF != nil {
		pairs = append(pairs, cborPair{key: 0x08, value: getAssertionUnsignedOutputsCBOR(r.UnsignedExtensionOutputs)})
	}
	return pairs.bytes(), nil
}

func ParseGetAssertionResponseCBOR(data []byte) (GetAssertionResponse, error) {
	root, err := parseCBOR(data)
	if err != nil {
		return GetAssertionResponse{}, err
	}
	m, ok := root.(map[int64]any)
	if !ok {
		return GetAssertionResponse{}, errors.New("getAssertion response must be a cbor map")
	}
	var out GetAssertionResponse
	if cred, ok := m[0x01].(map[string]any); ok {
		parsed := parseCredentialDescriptors([]any{cred})
		if len(parsed) == 1 {
			out.Credential = &parsed[0]
		}
	}
	if authData, ok := cborBytes(m[0x02]); ok {
		out.AuthenticatorData = CloneBytes(authData)
	}
	if sig, ok := cborBytes(m[0x03]); ok {
		out.Signature = CloneBytes(sig)
	}
	if user, ok := m[0x04].(map[string]any); ok {
		id, _ := cborBytes(user["id"])
		name, _ := user["name"].(string)
		displayName, _ := user["displayName"].(string)
		out.User = &PublicKeyCredentialUserEntity{ID: CloneBytes(id), Name: name, DisplayName: displayName}
	}
	if n, ok := m[0x05].(int64); ok {
		v := uint32(n)
		out.NumberOfCredentials = &v
	}
	if selected, ok := m[0x06].(bool); ok {
		out.UserSelected = &selected
	}
	if largeBlobKey, ok := cborBytes(m[0x07]); ok {
		out.LargeBlobKey = CloneBytes(largeBlobKey)
	}
	if unsigned, ok := m[0x08].(map[string]any); ok {
		out.UnsignedExtensionOutputs = parseGetAssertionUnsignedOutputs(unsigned)
	}
	return out, nil
}

func (r GetInfoResponse) MarshalCBOR() (Bytes, error) {
	pairs := cborMap{
		{key: 0x01, value: stringsAny(r.Versions)},
		{key: 0x03, value: Bytes(r.AAGUID[:])},
		{key: 0x04, value: getInfoOptionsCBOR(r.Options)},
	}
	if len(r.Extensions) > 0 {
		ext := make([]any, 0, len(r.Extensions))
		for _, e := range r.Extensions {
			ext = append(ext, string(e))
		}
		pairs = append(pairs, cborPair{key: 0x02, value: ext})
	}
	if len(r.Transports) > 0 {
		transports := make([]any, 0, len(r.Transports))
		for _, t := range r.Transports {
			transports = append(transports, string(t))
		}
		pairs = append(pairs, cborPair{key: 0x09, value: transports})
	}
	if r.MaxMsgSize != nil {
		pairs = append(pairs, cborPair{key: 0x05, value: *r.MaxMsgSize})
	}
	if len(r.PinProtocols) > 0 {
		items := make([]any, 0, len(r.PinProtocols))
		for _, p := range r.PinProtocols {
			items = append(items, uint64(p))
		}
		pairs = append(pairs, cborPair{key: 0x06, value: items})
	}
	if len(r.Algorithms) > 0 {
		pairs = append(pairs, cborPair{key: 0x0a, value: publicKeyCredentialParametersCBOR(r.Algorithms)})
	}
	pairs = appendGetInfoOptionalUint32(pairs, 0x0b, r.MaxSerializedLargeBlobArray)
	pairs = appendGetInfoOptionalBool(pairs, 0x0c, r.ForcePINChange)
	pairs = appendGetInfoOptionalUint32(pairs, 0x0d, r.MinPINLength)
	pairs = appendGetInfoOptionalUint32(pairs, 0x0e, r.FirmwareVersion)
	pairs = appendGetInfoOptionalUint32(pairs, 0x0f, r.MaxCredBlobLength)
	pairs = appendGetInfoOptionalUint32(pairs, 0x10, r.MaxRPIDsForSetMinPINLength)
	pairs = appendGetInfoOptionalUint32(pairs, 0x11, r.PreferredPlatformUVAttempts)
	pairs = appendGetInfoOptionalUint32(pairs, 0x12, r.UVModality)
	pairs = appendGetInfoOptionalUint32(pairs, 0x14, r.RemainingDiscoverableCredentials)
	if len(r.VendorPrototypeConfigCommands) > 0 {
		pairs = append(pairs, cborPair{key: 0x15, value: uint32sAny(r.VendorPrototypeConfigCommands)})
	}
	if len(r.AttestationFormats) > 0 {
		pairs = append(pairs, cborPair{key: 0x16, value: stringsAny(r.AttestationFormats)})
	}
	pairs = appendGetInfoOptionalUint32(pairs, 0x17, r.UVCountSinceLastPINEntry)
	pairs = appendGetInfoOptionalBool(pairs, 0x18, r.LongTouchForReset)
	if len(r.EncIdentifier) > 0 {
		pairs = append(pairs, cborPair{key: 0x19, value: r.EncIdentifier})
	}
	if len(r.TransportsForReset) > 0 {
		pairs = append(pairs, cborPair{key: 0x1a, value: transportsAny(r.TransportsForReset)})
	}
	pairs = appendGetInfoOptionalBool(pairs, 0x1b, r.PINComplexityPolicy)
	if len(r.PINComplexityPolicyURL) > 0 {
		pairs = append(pairs, cborPair{key: 0x1c, value: r.PINComplexityPolicyURL})
	}
	pairs = appendGetInfoOptionalUint32(pairs, 0x1d, r.MaxPINLength)
	return pairs.bytes(), nil
}

func ParseGetInfoResponseCBOR(data []byte) (GetInfoResponse, error) {
	root, err := parseCBOR(data)
	if err != nil {
		return GetInfoResponse{}, err
	}
	m, ok := root.(map[int64]any)
	if !ok {
		return GetInfoResponse{}, errors.New("getInfo response must be a cbor map")
	}
	var out GetInfoResponse
	if versions, ok := m[0x01].([]any); ok {
		for _, v := range versions {
			if s, ok := v.(string); ok {
				out.Versions = append(out.Versions, s)
			}
		}
	}
	if extensions, ok := m[0x02].([]any); ok {
		for _, v := range extensions {
			if s, ok := v.(string); ok {
				out.Extensions = append(out.Extensions, GetInfoExtension(s))
			}
		}
	}
	if aaguid, ok := cborBytes(m[0x03]); ok && len(aaguid) == 16 {
		copy(out.AAGUID[:], aaguid)
	}
	if opts, ok := m[0x04].(map[string]any); ok {
		out.Options = GetInfoOptions{
			PlatformDevice:   boolFromMap(opts, "plat", false),
			ResidentKey:      boolFromMap(opts, "rk", false),
			UserPresence:     boolFromMap(opts, "up", false),
			UserVerification: boolFromMap(opts, "uv", false),
			ClientPIN:        boolFromMap(opts, "clientPin", false),
			CredentialMgmt:   boolFromMap(opts, "credentialMgmtPreview", false),
		}
		out.Options.PinUVAuthToken = boolPtrFromMap(opts, "pinUvAuthToken")
		out.Options.NoMCGAPermissionsWithClientPIN = boolPtrFromMap(opts, "noMcGaPermissionsWithClientPin")
		out.Options.LargeBlobs = boolPtrFromMap(opts, "largeBlobs")
		out.Options.EnterpriseAttestation = boolPtrFromMap(opts, "ep")
		out.Options.BioEnroll = boolPtrFromMap(opts, "bioEnroll")
		out.Options.UserVerificationMgmtPreview = boolPtrFromMap(opts, "userVerificationMgmtPreview")
		out.Options.UVBioEnroll = boolPtrFromMap(opts, "uvBioEnroll")
		out.Options.AuthenticatorConfig = boolPtrFromMap(opts, "authnrCfg")
		out.Options.UVAuthenticatorConfig = boolPtrFromMap(opts, "uvAcfg")
		out.Options.CredMgmt = boolPtrFromMap(opts, "credMgmt")
		out.Options.SetMinPINLength = boolPtrFromMap(opts, "setMinPINLength")
		out.Options.MakeCredentialUVNotRequired = boolPtrFromMap(opts, "makeCredUvNotRqd")
		out.Options.AlwaysRequireUserVerification = boolPtrFromMap(opts, "alwaysUv")
	}
	out.MaxMsgSize = uint64PtrFromCBOR(m[0x05])
	if pinProtocols, ok := m[0x06].([]any); ok {
		for _, v := range pinProtocols {
			if n, ok := cborUint8(v); ok {
				out.PinProtocols = append(out.PinProtocols, n)
			}
		}
	}
	if transports, ok := m[0x09].([]any); ok {
		for _, v := range transports {
			if s, ok := v.(string); ok {
				out.Transports = append(out.Transports, AuthenticatorTransport(s))
			}
		}
	}
	if algorithms, ok := m[0x0a].([]any); ok {
		out.Algorithms = parseCredentialParameters(algorithms)
	}
	out.MaxSerializedLargeBlobArray = uint32PtrFromCBOR(m[0x0b])
	out.ForcePINChange = boolPtrFromCBOR(m[0x0c])
	out.MinPINLength = uint32PtrFromCBOR(m[0x0d])
	out.FirmwareVersion = uint32PtrFromCBOR(m[0x0e])
	out.MaxCredBlobLength = uint32PtrFromCBOR(m[0x0f])
	out.MaxRPIDsForSetMinPINLength = uint32PtrFromCBOR(m[0x10])
	out.PreferredPlatformUVAttempts = uint32PtrFromCBOR(m[0x11])
	out.UVModality = uint32PtrFromCBOR(m[0x12])
	out.RemainingDiscoverableCredentials = uint32PtrFromCBOR(m[0x14])
	if commands, ok := m[0x15].([]any); ok {
		out.VendorPrototypeConfigCommands = uint32sFromCBOR(commands)
	}
	if formats, ok := m[0x16].([]any); ok {
		for _, v := range formats {
			if s, ok := v.(string); ok {
				out.AttestationFormats = append(out.AttestationFormats, s)
			}
		}
	}
	out.UVCountSinceLastPINEntry = uint32PtrFromCBOR(m[0x17])
	out.LongTouchForReset = boolPtrFromCBOR(m[0x18])
	if encIdentifier, ok := cborBytes(m[0x19]); ok {
		out.EncIdentifier = CloneBytes(encIdentifier)
	}
	if transportsForReset, ok := m[0x1a].([]any); ok {
		for _, v := range transportsForReset {
			if s, ok := v.(string); ok {
				out.TransportsForReset = append(out.TransportsForReset, AuthenticatorTransport(s))
			}
		}
	}
	out.PINComplexityPolicy = boolPtrFromCBOR(m[0x1b])
	if url, ok := cborBytes(m[0x1c]); ok {
		out.PINComplexityPolicyURL = CloneBytes(url)
	}
	out.MaxPINLength = uint32PtrFromCBOR(m[0x1d])
	return out, nil
}

func publicKeyCredentialParametersCBOR(params []PublicKeyCredentialParameters) []any {
	out := make([]any, 0, len(params))
	for _, p := range params {
		out = append(out, cborTextMap{
			{key: "type", value: string(p.Type)},
			{key: "alg", value: int64(p.Alg)},
		})
	}
	return out
}

func credentialDescriptorsCBOR(desc []PublicKeyCredentialDescriptor) []any {
	out := make([]any, 0, len(desc))
	for _, d := range desc {
		m := cborTextMap{
			{key: "type", value: string(d.Type)},
			{key: "id", value: d.ID},
		}
		if len(d.Transports) > 0 {
			transports := make([]any, 0, len(d.Transports))
			for _, t := range d.Transports {
				transports = append(transports, string(t))
			}
			m = append(m, cborTextPair{key: "transports", value: transports})
		}
		out = append(out, m)
	}
	return out
}

func optionsCBOR(rk, up, uv bool) cborTextMap {
	return cborTextMap{
		{key: "rk", value: rk},
		{key: "up", value: up},
		{key: "uv", value: uv},
	}
}

func makeCredentialExtensionsCBOR(ext *MakeCredentialExtensionInputs) cborTextMap {
	m := cborTextMap{}
	if ext.HmacSecret != nil {
		m = append(m, cborTextPair{key: "hmac-secret", value: *ext.HmacSecret})
	}
	if ext.HmacSecretMC != nil {
		m = append(m, cborTextPair{key: "hmac-secret-mc", value: hmacGetSecretInputCBOR(ext.HmacSecretMC)})
	}
	if ext.PRF != nil {
		m = append(m, cborTextPair{key: "prf", value: prfInputsCBOR(ext.PRF)})
	}
	return m
}

func getAssertionExtensionsCBOR(ext *GetAssertionExtensionInputs) cborTextMap {
	m := cborTextMap{}
	if ext.HmacSecret != nil {
		m = append(m, cborTextPair{key: "hmac-secret", value: hmacGetSecretInputCBOR(ext.HmacSecret)})
	}
	if ext.PRF != nil {
		m = append(m, cborTextPair{key: "prf", value: prfInputsCBOR(ext.PRF)})
	}
	return m
}

func prfInputsCBOR(in *AuthenticatorPRFInputs) cborTextMap {
	m := cborTextMap{}
	if in.Eval != nil {
		m = append(m, cborTextPair{key: "eval", value: prfValuesCBOR(*in.Eval)})
	}
	return m
}

func prfValuesCBOR(v AuthenticatorPRFValues) cborTextMap {
	m := cborTextMap{{key: "first", value: Bytes(v.First[:])}}
	if v.Second != nil {
		m = append(m, cborTextPair{key: "second", value: Bytes(v.Second[:])})
	}
	return m
}

func hmacGetSecretInputCBOR(in *HmacGetSecretInput) cborMap {
	m := cborMap{
		{key: 0x02, value: in.SaltEnc},
		{key: 0x03, value: in.SaltAuth},
	}
	if in.PinUVAuthProtocol != nil {
		m = append(m, cborPair{key: 0x04, value: uint64(*in.PinUVAuthProtocol)})
	}
	return m
}

func getInfoOptionsCBOR(opts GetInfoOptions) cborTextMap {
	m := cborTextMap{
		{key: "plat", value: opts.PlatformDevice},
		{key: "rk", value: opts.ResidentKey},
		{key: "up", value: opts.UserPresence},
		{key: "uv", value: opts.UserVerification},
		{key: "clientPin", value: opts.ClientPIN},
		{key: "credentialMgmtPreview", value: opts.CredentialMgmt},
	}
	m = appendOptionalBool(m, "pinUvAuthToken", opts.PinUVAuthToken)
	m = appendOptionalBool(m, "noMcGaPermissionsWithClientPin", opts.NoMCGAPermissionsWithClientPIN)
	m = appendOptionalBool(m, "largeBlobs", opts.LargeBlobs)
	m = appendOptionalBool(m, "ep", opts.EnterpriseAttestation)
	m = appendOptionalBool(m, "bioEnroll", opts.BioEnroll)
	m = appendOptionalBool(m, "userVerificationMgmtPreview", opts.UserVerificationMgmtPreview)
	m = appendOptionalBool(m, "uvBioEnroll", opts.UVBioEnroll)
	m = appendOptionalBool(m, "authnrCfg", opts.AuthenticatorConfig)
	m = appendOptionalBool(m, "uvAcfg", opts.UVAuthenticatorConfig)
	m = appendOptionalBool(m, "credMgmt", opts.CredMgmt)
	m = appendOptionalBool(m, "setMinPINLength", opts.SetMinPINLength)
	m = appendOptionalBool(m, "makeCredUvNotRqd", opts.MakeCredentialUVNotRequired)
	m = appendOptionalBool(m, "alwaysUv", opts.AlwaysRequireUserVerification)
	return m
}

func stringsAny(values []string) []any {
	out := make([]any, 0, len(values))
	for _, v := range values {
		out = append(out, v)
	}
	return out
}

func uint32sAny(values []uint32) []any {
	out := make([]any, 0, len(values))
	for _, v := range values {
		out = append(out, uint64(v))
	}
	return out
}

func transportsAny(values []AuthenticatorTransport) []any {
	out := make([]any, 0, len(values))
	for _, v := range values {
		out = append(out, string(v))
	}
	return out
}

func appendOptionalBool(m cborTextMap, key string, value *bool) cborTextMap {
	if value == nil {
		return m
	}
	return append(m, cborTextPair{key: key, value: *value})
}

func appendGetInfoOptionalBool(m cborMap, key int64, value *bool) cborMap {
	if value == nil {
		return m
	}
	return append(m, cborPair{key: key, value: *value})
}

func appendGetInfoOptionalUint32(m cborMap, key int64, value *uint32) cborMap {
	if value == nil {
		return m
	}
	return append(m, cborPair{key: key, value: uint64(*value)})
}

func makeCredentialUnsignedOutputsCBOR(out *MakeCredentialUnsignedExtensionOutputs) cborTextMap {
	m := cborTextMap{}
	if out.PRF != nil {
		prf := cborTextMap{{key: "enabled", value: out.PRF.Enabled}}
		if out.PRF.Results != nil {
			prf = append(prf, cborTextPair{key: "results", value: prfValuesCBOR(*out.PRF.Results)})
		}
		m = append(m, cborTextPair{key: "prf", value: prf})
	}
	return m
}

func getAssertionUnsignedOutputsCBOR(out *GetAssertionUnsignedExtensionOutputs) cborTextMap {
	m := cborTextMap{}
	if out.PRF != nil {
		m = append(m, cborTextPair{key: "prf", value: cborTextMap{{key: "results", value: prfValuesCBOR(out.PRF.Results)}}})
	}
	return m
}

func parseMakeCredentialUnsignedOutputs(m map[string]any) *MakeCredentialUnsignedExtensionOutputs {
	prfMap, ok := m["prf"].(map[string]any)
	if !ok {
		return nil
	}
	out := &MakeCredentialUnsignedExtensionOutputs{PRF: &AuthenticatorPRFMakeOutputs{}}
	out.PRF.Enabled, _ = prfMap["enabled"].(bool)
	if results, ok := prfMap["results"].(map[string]any); ok {
		out.PRF.Results = parsePRFValues(results)
	}
	return out
}

func parseGetAssertionUnsignedOutputs(m map[string]any) *GetAssertionUnsignedExtensionOutputs {
	prfMap, ok := m["prf"].(map[string]any)
	if !ok {
		return nil
	}
	results, ok := prfMap["results"].(map[string]any)
	if !ok {
		return nil
	}
	values := parsePRFValues(results)
	if values == nil {
		return nil
	}
	return &GetAssertionUnsignedExtensionOutputs{PRF: &AuthenticatorPRFGetOutputs{Results: *values}}
}

type cborTextPair struct {
	key   string
	value any
}

type cborTextMap []cborTextPair

func (m cborTextMap) bytes() Bytes {
	out := appendMajor(nil, 5, uint64(len(m)))
	for _, p := range m {
		out = appendText(out, p.key)
		out = appendCBORValue(out, p.value)
	}
	return out
}

func parseCBOR(data []byte) (any, error) {
	v, n, err := parseCBORAt(data, 0)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, errors.New("trailing cbor data")
	}
	return v, nil
}

func parseCBORAt(data []byte, offset int) (any, int, error) {
	if offset >= len(data) {
		return nil, offset, errors.New("cbor truncated")
	}
	initial := data[offset]
	major := initial >> 5
	n, header, err := cborReadArgument(data[offset:])
	if err != nil {
		return nil, offset, err
	}
	pos := offset + header
	switch major {
	case 0:
		return int64(n), pos, nil
	case 1:
		return -1 - int64(n), pos, nil
	case 2:
		end := pos + int(n)
		if end > len(data) {
			return nil, offset, errors.New("cbor bytes truncated")
		}
		return CloneBytes(data[pos:end]), end, nil
	case 3:
		end := pos + int(n)
		if end > len(data) {
			return nil, offset, errors.New("cbor text truncated")
		}
		return string(data[pos:end]), end, nil
	case 4:
		arr := make([]any, 0, n)
		for i := 0; i < int(n); i++ {
			v, next, err := parseCBORAt(data, pos)
			if err != nil {
				return nil, offset, err
			}
			arr = append(arr, v)
			pos = next
		}
		return arr, pos, nil
	case 5:
		intMap := map[int64]any{}
		textMap := map[string]any{}
		allText := true
		allInt := true
		for i := 0; i < int(n); i++ {
			k, next, err := parseCBORAt(data, pos)
			if err != nil {
				return nil, offset, err
			}
			pos = next
			v, next, err := parseCBORAt(data, pos)
			if err != nil {
				return nil, offset, err
			}
			pos = next
			switch key := k.(type) {
			case string:
				textMap[key] = v
				allInt = false
			case int64:
				intMap[key] = v
				allText = false
			default:
				return nil, offset, fmt.Errorf("unsupported cbor map key %T", k)
			}
		}
		if allText {
			return textMap, pos, nil
		}
		if allInt {
			return intMap, pos, nil
		}
		return nil, offset, errors.New("mixed cbor map key types are unsupported")
	case 7:
		switch initial {
		case 0xf4:
			return false, pos, nil
		case 0xf5:
			return true, pos, nil
		case 0xf6:
			return nil, pos, nil
		default:
			return nil, offset, errors.New("unsupported cbor simple value")
		}
	default:
		return nil, offset, errors.New("unsupported cbor major type")
	}
}

func parseCredentialParameters(items []any) []PublicKeyCredentialParameters {
	out := make([]PublicKeyCredentialParameters, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ty, _ := m["type"].(string)
		alg, _ := m["alg"].(int64)
		out = append(out, PublicKeyCredentialParameters{Type: PublicKeyCredentialType(ty), Alg: COSEAlgorithmIdentifier(alg)})
	}
	return out
}

func parseCredentialDescriptors(items []any) []PublicKeyCredentialDescriptor {
	out := make([]PublicKeyCredentialDescriptor, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ty, _ := m["type"].(string)
		id, _ := cborBytes(m["id"])
		out = append(out, PublicKeyCredentialDescriptor{Type: PublicKeyCredentialType(ty), ID: CloneBytes(id)})
	}
	return out
}

func parseMakeCredentialExtensions(m map[string]any) *MakeCredentialExtensionInputs {
	out := &MakeCredentialExtensionInputs{}
	if v, ok := m["hmac-secret"].(bool); ok {
		out.HmacSecret = &v
	}
	if v, ok := m["hmac-secret-mc"].(map[int64]any); ok {
		out.HmacSecretMC = parseHmacGetSecretInput(v)
	}
	if v, ok := m["prf"].(map[string]any); ok {
		out.PRF = parsePRFInputs(v)
	}
	if !out.HasContents() {
		return nil
	}
	return out
}

func parseGetAssertionExtensions(m map[string]any) *GetAssertionExtensionInputs {
	out := &GetAssertionExtensionInputs{}
	if v, ok := m["prf"].(map[string]any); ok {
		out.PRF = parsePRFInputs(v)
	}
	if !out.HasContents() {
		return nil
	}
	return out
}

func parseHmacGetSecretInput(m map[int64]any) *HmacGetSecretInput {
	saltEnc, ok := cborBytes(m[0x02])
	if !ok {
		return nil
	}
	saltAuth, ok := cborBytes(m[0x03])
	if !ok {
		return nil
	}
	out := &HmacGetSecretInput{
		SaltEnc:  CloneBytes(saltEnc),
		SaltAuth: CloneBytes(saltAuth),
	}
	if protocol, ok := cborUint8(m[0x04]); ok {
		out.PinUVAuthProtocol = &protocol
	}
	return out
}

func parsePRFInputs(m map[string]any) *AuthenticatorPRFInputs {
	out := &AuthenticatorPRFInputs{}
	if eval, ok := m["eval"].(map[string]any); ok {
		out.Eval = parsePRFValues(eval)
	}
	if out.Eval == nil {
		return nil
	}
	return out
}

func parsePRFValues(m map[string]any) *AuthenticatorPRFValues {
	firstBytes, ok := cborBytes(m["first"])
	if !ok || len(firstBytes) != 32 {
		return nil
	}
	var first [32]byte
	copy(first[:], firstBytes)
	var second *[32]byte
	if secondBytes, ok := cborBytes(m["second"]); ok && len(secondBytes) == 32 {
		var v [32]byte
		copy(v[:], secondBytes)
		second = &v
	}
	return &AuthenticatorPRFValues{First: first, Second: second}
}

func parseMakeCredentialOptions(m map[string]any) MakeCredentialOptions {
	return MakeCredentialOptions{
		ResidentKey:      boolFromMap(m, "rk", false),
		UserPresence:     boolFromMap(m, "up", true),
		UserVerification: boolFromMap(m, "uv", false),
	}
}

func boolFromMap(m map[string]any, key string, fallback bool) bool {
	v, ok := m[key].(bool)
	if !ok {
		return fallback
	}
	return v
}

func boolPtrFromMap(m map[string]any, key string) *bool {
	v, ok := m[key].(bool)
	if !ok {
		return nil
	}
	return &v
}

func boolPtrFromCBOR(v any) *bool {
	b, ok := v.(bool)
	if !ok {
		return nil
	}
	return &b
}

func uint64PtrFromCBOR(v any) *uint64 {
	n, ok := v.(int64)
	if !ok || n < 0 {
		return nil
	}
	out := uint64(n)
	return &out
}

func uint32PtrFromCBOR(v any) *uint32 {
	n, ok := v.(int64)
	if !ok || n < 0 || n > int64(^uint32(0)) {
		return nil
	}
	out := uint32(n)
	return &out
}

func uint32sFromCBOR(values []any) []uint32 {
	out := make([]uint32, 0, len(values))
	for _, v := range values {
		if n := uint32PtrFromCBOR(v); n != nil {
			out = append(out, *n)
		}
	}
	return out
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func cborBytes(v any) ([]byte, bool) {
	switch b := v.(type) {
	case []byte:
		return b, true
	case Bytes:
		return b, true
	default:
		return nil, false
	}
}

func cborUint8(v any) (uint8, bool) {
	n, ok := v.(int64)
	if !ok || n < 0 || n > 255 {
		return 0, false
	}
	return uint8(n), true
}
