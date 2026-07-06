package client

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/yashikota/passkey-go/publicsuffix"
	"github.com/yashikota/passkey-go/types"
)

const (
	minCeremonyTimeout = 300_000 * time.Millisecond
	maxCeremonyTimeout = 600_000 * time.Millisecond
)

type Client struct {
	backend                       AuthenticatorBackend
	allowInsecureLocalhost        bool
	userVerificationWhenPreferred bool
	relatedOriginFetcher          RelatedOriginFetcher
	assetLinkFetcher              AssetLinkFetcher
	tldProvider                   publicsuffix.EffectiveTLDProvider
}

type Option func(*Client)

func AllowsInsecureLocalhost(allowed bool) Option {
	return func(c *Client) { c.allowInsecureLocalhost = allowed }
}

func UserVerificationWhenPreferred(enabled bool) Option {
	return func(c *Client) { c.userVerificationWhenPreferred = enabled }
}

func WithRelatedOriginFetcher(fetcher RelatedOriginFetcher) Option {
	return func(c *Client) { c.relatedOriginFetcher = fetcher }
}

func WithTLDProvider(provider publicsuffix.EffectiveTLDProvider) Option {
	return func(c *Client) { c.tldProvider = provider }
}

func WithAssetLinkFetcher(fetcher AssetLinkFetcher) Option {
	return func(c *Client) { c.assetLinkFetcher = fetcher }
}

func New(backend AuthenticatorBackend, opts ...Option) *Client {
	c := &Client{
		backend:                       backend,
		userVerificationWhenPreferred: true,
		tldProvider:                   publicsuffix.NewProvider(),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func (c *Client) Register(ctx context.Context, origin *url.URL, opts types.CredentialCreationOptions, data ClientData) (*types.CreatedPublicKeyCredential, error) {
	if c.backend == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorInvalidState, "backend is nil")
	}
	if data == nil {
		data = DefaultClientData{}
	}
	var cancel context.CancelFunc
	ctx, cancel = ceremonyContext(ctx, opts.PublicKey.Timeout)
	defer cancel()
	rpID, err := c.registrationRPID(ctx, origin, opts.PublicKey.RP.ID)
	if err != nil {
		return nil, err
	}
	info, err := c.backend.GetInfo(ctx)
	if err != nil {
		return nil, err
	}
	clientDataJSON, err := data.Create("webauthn.create", opts.PublicKey.Challenge, origin.String())
	if err != nil {
		return nil, err
	}
	clientDataHash := data.Hash()
	if clientDataHash == nil {
		hash := sha256.Sum256(clientDataJSON)
		clientDataHash = hash[:]
	}
	uv := wantsUserVerification(opts.PublicKey.AuthenticatorSelection, c.userVerificationWhenPreferred)
	rk := wantsResidentKey(opts.PublicKey.AuthenticatorSelection, info.SupportsResidentKey)
	params := RegistrationParams{
		RPID:             rpID,
		RPName:           opts.PublicKey.RP.Name,
		User:             opts.PublicKey.User,
		Challenge:        opts.PublicKey.Challenge,
		Origin:           origin.String(),
		ClientDataJSON:   clientDataJSON,
		ClientDataHash:   clientDataHash,
		PubKeyCredParams: opts.PublicKey.PubKeyCredParams,
		ExcludeList:      opts.PublicKey.ExcludeCredentials,
		ResidentKey:      rk,
		UserPresence:     true,
		UserVerification: uv,
		Extensions:       registrationExtensions(opts.PublicKey.Extensions),
	}
	result, err := c.backend.MakeCredential(ctx, params)
	if err != nil {
		return nil, err
	}
	finalClientDataJSON := clientDataJSON
	if result.ClientDataJSON != nil {
		finalClientDataJSON = result.ClientDataJSON
	}
	return &types.CreatedPublicKeyCredential{
		ID:    base64.RawURLEncoding.EncodeToString(result.CredentialID),
		RawID: result.CredentialID,
		Type:  types.PublicKeyCredentialTypePublicKey,
		Response: types.AuthenticatorAttestationResponse{
			ClientDataJSON:     finalClientDataJSON,
			AttestationObject:  types.CBORAttestationObject(result.Format, result.AuthenticatorData, result.AttestationStatement),
			AuthenticatorData:  result.AuthenticatorData,
			PublicKey:          result.PublicKey,
			PublicKeyAlgorithm: types.COSEAlgES256,
			Transports:         append([]types.AuthenticatorTransport(nil), c.backend.Transports()...),
		},
		AuthenticatorAttachment: ptr(types.AuthenticatorAttachmentPlatform),
		ClientExtensionResults:  registrationExtensionOutputs(opts.PublicKey.Extensions, rk, result),
	}, nil
}

func (c *Client) Authenticate(ctx context.Context, origin *url.URL, opts types.CredentialRequestOptions, mediation *types.CredentialMediationRequirement) (*types.AuthenticatedPublicKeyCredential, error) {
	if c.backend == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorInvalidState, "backend is nil")
	}
	var cancel context.CancelFunc
	ctx, cancel = ceremonyContext(ctx, opts.PublicKey.Timeout)
	defer cancel()
	rpID, err := c.authenticationRPID(ctx, origin, opts.PublicKey.RPID)
	if err != nil {
		return nil, err
	}
	clientDataJSON, err := DefaultClientData{}.Create("webauthn.get", opts.PublicKey.Challenge, origin.String())
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(clientDataJSON)
	uv := opts.PublicKey.UserVerification == types.UserVerificationRequired ||
		(opts.PublicKey.UserVerification == types.UserVerificationPreferred && c.userVerificationWhenPreferred)
	params := AuthenticationParams{
		RPID:             rpID,
		Challenge:        opts.PublicKey.Challenge,
		Origin:           origin.String(),
		ClientDataJSON:   clientDataJSON,
		ClientDataHash:   hash[:],
		AllowList:        opts.PublicKey.AllowCredentials,
		UserPresence:     true,
		UserVerification: uv,
		Extensions:       authenticationExtensions(opts.PublicKey.Extensions, opts.PublicKey.AllowCredentials),
	}
	applyMediation(&params, mediation)
	result, err := c.backend.GetAssertion(ctx, params)
	if err != nil {
		return nil, err
	}
	if len(result.CredentialID) == 0 {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorUnknown, "authenticator did not return credential")
	}
	finalClientDataJSON := clientDataJSON
	if result.ClientDataJSON != nil {
		finalClientDataJSON = result.ClientDataJSON
	}
	return &types.AuthenticatedPublicKeyCredential{
		ID:    base64.RawURLEncoding.EncodeToString(result.CredentialID),
		RawID: result.CredentialID,
		Type:  types.PublicKeyCredentialTypePublicKey,
		Response: types.AuthenticatorAssertionResponse{
			ClientDataJSON:    finalClientDataJSON,
			AuthenticatorData: result.AuthenticatorData,
			Signature:         result.Signature,
			UserHandle:        result.UserHandle,
		},
		AuthenticatorAttachment: ptr(types.AuthenticatorAttachmentPlatform),
		ClientExtensionResults:  authenticationExtensionOutputsFromResult(result),
	}, nil
}

func (c *Client) RegisterAndroid(ctx context.Context, link *UnverifiedAssetLink, opts types.CredentialCreationOptions, data ClientData) (*types.CreatedPublicKeyCredential, error) {
	if c.backend == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorInvalidState, "backend is nil")
	}
	if data == nil {
		data = DefaultClientData{}
	}
	var cancel context.CancelFunc
	ctx, cancel = ceremonyContext(ctx, opts.PublicKey.Timeout)
	defer cancel()
	if err := link.Validate(ctx, c.assetLinkFetcher); err != nil {
		return nil, err
	}
	rpID, err := validateAndroidRPID(c.tldProvider, link, opts.PublicKey.RP.ID)
	if err != nil {
		return nil, err
	}
	info, err := c.backend.GetInfo(ctx)
	if err != nil {
		return nil, err
	}
	clientDataJSON, err := data.Create("webauthn.create", opts.PublicKey.Challenge, link.Origin())
	if err != nil {
		return nil, err
	}
	clientDataHash := data.Hash()
	if clientDataHash == nil {
		hash := sha256.Sum256(clientDataJSON)
		clientDataHash = hash[:]
	}
	uv := wantsUserVerification(opts.PublicKey.AuthenticatorSelection, c.userVerificationWhenPreferred)
	rk := wantsResidentKey(opts.PublicKey.AuthenticatorSelection, info.SupportsResidentKey)
	params := RegistrationParams{
		RPID:             rpID,
		RPName:           opts.PublicKey.RP.Name,
		User:             opts.PublicKey.User,
		Challenge:        opts.PublicKey.Challenge,
		Origin:           link.Origin(),
		ClientDataJSON:   clientDataJSON,
		ClientDataHash:   clientDataHash,
		PubKeyCredParams: opts.PublicKey.PubKeyCredParams,
		ExcludeList:      opts.PublicKey.ExcludeCredentials,
		ResidentKey:      rk,
		UserPresence:     true,
		UserVerification: uv,
		Extensions:       registrationExtensions(opts.PublicKey.Extensions),
	}
	result, err := c.backend.MakeCredential(ctx, params)
	if err != nil {
		return nil, err
	}
	finalClientDataJSON := clientDataJSON
	if result.ClientDataJSON != nil {
		finalClientDataJSON = result.ClientDataJSON
	}
	return &types.CreatedPublicKeyCredential{
		ID:    base64.RawURLEncoding.EncodeToString(result.CredentialID),
		RawID: result.CredentialID,
		Type:  types.PublicKeyCredentialTypePublicKey,
		Response: types.AuthenticatorAttestationResponse{
			ClientDataJSON:     finalClientDataJSON,
			AttestationObject:  types.CBORAttestationObject(result.Format, result.AuthenticatorData, result.AttestationStatement),
			AuthenticatorData:  result.AuthenticatorData,
			PublicKey:          result.PublicKey,
			PublicKeyAlgorithm: types.COSEAlgES256,
			Transports:         append([]types.AuthenticatorTransport(nil), c.backend.Transports()...),
		},
		AuthenticatorAttachment: ptr(types.AuthenticatorAttachmentPlatform),
		ClientExtensionResults:  registrationExtensionOutputs(opts.PublicKey.Extensions, rk, result),
	}, nil
}

func (c *Client) AuthenticateAndroid(ctx context.Context, link *UnverifiedAssetLink, opts types.CredentialRequestOptions, mediation *types.CredentialMediationRequirement) (*types.AuthenticatedPublicKeyCredential, error) {
	if c.backend == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorInvalidState, "backend is nil")
	}
	var cancel context.CancelFunc
	ctx, cancel = ceremonyContext(ctx, opts.PublicKey.Timeout)
	defer cancel()
	if err := link.Validate(ctx, c.assetLinkFetcher); err != nil {
		return nil, err
	}
	rpID, err := validateAndroidRPID(c.tldProvider, link, opts.PublicKey.RPID)
	if err != nil {
		return nil, err
	}
	clientDataJSON, err := DefaultClientData{}.Create("webauthn.get", opts.PublicKey.Challenge, link.Origin())
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(clientDataJSON)
	uv := opts.PublicKey.UserVerification == types.UserVerificationRequired ||
		(opts.PublicKey.UserVerification == types.UserVerificationPreferred && c.userVerificationWhenPreferred)
	params := AuthenticationParams{
		RPID:             rpID,
		Challenge:        opts.PublicKey.Challenge,
		Origin:           link.Origin(),
		ClientDataJSON:   clientDataJSON,
		ClientDataHash:   hash[:],
		AllowList:        opts.PublicKey.AllowCredentials,
		UserPresence:     true,
		UserVerification: uv,
		Extensions:       authenticationExtensions(opts.PublicKey.Extensions, opts.PublicKey.AllowCredentials),
	}
	applyMediation(&params, mediation)
	result, err := c.backend.GetAssertion(ctx, params)
	if err != nil {
		return nil, err
	}
	if len(result.CredentialID) == 0 {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorUnknown, "authenticator did not return credential")
	}
	finalClientDataJSON := clientDataJSON
	if result.ClientDataJSON != nil {
		finalClientDataJSON = result.ClientDataJSON
	}
	return &types.AuthenticatedPublicKeyCredential{
		ID:    base64.RawURLEncoding.EncodeToString(result.CredentialID),
		RawID: result.CredentialID,
		Type:  types.PublicKeyCredentialTypePublicKey,
		Response: types.AuthenticatorAssertionResponse{
			ClientDataJSON:    finalClientDataJSON,
			AuthenticatorData: result.AuthenticatorData,
			Signature:         result.Signature,
			UserHandle:        result.UserHandle,
		},
		AuthenticatorAttachment: ptr(types.AuthenticatorAttachmentPlatform),
		ClientExtensionResults:  authenticationExtensionOutputsFromResult(result),
	}, nil
}

// applyMediation applies CredentialMediationRequirement semantics to authentication params.
func applyMediation(params *AuthenticationParams, mediation *types.CredentialMediationRequirement) {
	med := types.CredentialMediationOptional
	if mediation != nil {
		med = *mediation
	}
	switch med {
	case types.CredentialMediationSilent:
		// No user interaction allowed: disable UP and UV.
		params.UserPresence = false
		params.UserVerification = false
	case types.CredentialMediationConditional:
		// Passkey autofill: only discoverable credentials, empty allowList.
		params.AllowList = nil
	case types.CredentialMediationRequired:
		// Always show UI (standard behavior, UserPresence already true).
	case types.CredentialMediationOptional:
		// Default behavior, no changes.
	}
}

func (c *Client) registrationRPID(ctx context.Context, origin *url.URL, requested *string) (string, error) {
	if err := c.validateOrigin(origin); err != nil {
		return "", err
	}
	if requested == nil || *requested == "" {
		return originHost(origin), nil
	}
	return c.validateRPID(ctx, origin, *requested)
}

func (c *Client) authenticationRPID(ctx context.Context, origin *url.URL, requested *string) (string, error) {
	if err := c.validateOrigin(origin); err != nil {
		return "", err
	}
	if requested == nil || *requested == "" {
		return originHost(origin), nil
	}
	return c.validateRPID(ctx, origin, *requested)
}

func (c *Client) validateOrigin(origin *url.URL) error {
	if origin == nil {
		return types.NewWebAuthnError(types.WebAuthnErrorSecurity, "origin is nil")
	}
	if origin.Scheme != "https" && !(c.allowInsecureLocalhost && isLocalhost(originHost(origin))) {
		return types.NewWebAuthnError(types.WebAuthnErrorSecurity, "origin must be https")
	}
	return nil
}

func (c *Client) validateRPID(ctx context.Context, origin *url.URL, rpID string) (string, error) {
	if err := c.validateOrigin(origin); err != nil {
		return "", err
	}
	host := originHost(origin)
	rpID = strings.TrimSuffix(strings.ToLower(rpID), ".")
	if !publicsuffix.IsRegistrableDomainOrSubdomainWithProvider(c.tldProvider, rpID, host) {
		ok, err := validateRelatedOrigins(ctx, c.tldProvider, c.relatedOriginFetcher, rpID, host)
		if err != nil {
			return "", err
		}
		if ok {
			return rpID, nil
		}
		return "", types.NewWebAuthnError(types.WebAuthnErrorSecurity, "rp id is not a registrable suffix of origin")
	}
	return rpID, nil
}

func originHost(origin *url.URL) string {
	if origin == nil {
		return ""
	}
	host := strings.ToLower(origin.Hostname())
	if host == "" {
		host = strings.ToLower(origin.Host)
	}
	return strings.TrimSuffix(host, ".")
}

func isLocalhost(host string) bool {
	host = strings.ToLower(host)
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || net.ParseIP(host) != nil
}

func wantsResidentKey(sel *types.AuthenticatorSelectionCriteria, authenticatorSupportsRK bool) bool {
	if sel == nil {
		return false
	}
	if sel.RequireResidentKey {
		return true
	}
	if sel.ResidentKey == nil {
		return false
	}
	switch *sel.ResidentKey {
	case types.ResidentKeyRequired:
		return true
	case types.ResidentKeyPreferred:
		return authenticatorSupportsRK
	default:
		return false
	}
}

func wantsUserVerification(sel *types.AuthenticatorSelectionCriteria, preferredEnabled bool) bool {
	if sel == nil || sel.UserVerification == nil {
		return false
	}
	return *sel.UserVerification == types.UserVerificationRequired ||
		(*sel.UserVerification == types.UserVerificationPreferred && preferredEnabled)
}

func ceremonyContext(parent context.Context, timeout *uint32) (context.Context, context.CancelFunc) {
	ms := minCeremonyTimeout
	if timeout != nil {
		ms = time.Duration(*timeout) * time.Millisecond
		if ms < minCeremonyTimeout {
			ms = minCeremonyTimeout
		}
		if ms > maxCeremonyTimeout {
			ms = maxCeremonyTimeout
		}
	}
	return context.WithTimeout(parent, ms)
}

func ptr[T any](v T) *T { return &v }

func registrationExtensions(in *types.AuthenticationExtensionsClientInputs) *types.MakeCredentialExtensionInputs {
	if in == nil {
		return nil
	}
	out := &types.MakeCredentialExtensionInputs{}
	if in.PRF != nil || in.PRFAlreadyHashed != nil {
		request := true
		out.HmacSecret = &request
		out.PRF = authenticatorPRFInput(in.PRFAlreadyHashed)
		if out.PRF == nil {
			out.PRF = authenticatorPRFInput(in.PRF)
		}
	}
	if !out.HasContents() {
		return nil
	}
	return out
}

func authenticationExtensions(in *types.AuthenticationExtensionsClientInputs, allow []types.PublicKeyCredentialDescriptor) *types.GetAssertionExtensionInputs {
	if in == nil || in.PRF == nil {
		return nil
	}
	out := &types.GetAssertionExtensionInputs{PRF: authenticatorPRFInput(in.PRF)}
	if len(allow) == 1 && in.PRF.EvalByCredential != nil {
		id := string(allow[0].ID)
		if v, ok := in.PRF.EvalByCredential[id]; ok {
			out.PRF = &types.AuthenticatorPRFInputs{Eval: authenticatorPRFValues(v)}
		}
	}
	if !out.HasContents() {
		return nil
	}
	return out
}

func authenticatorPRFInput(in *types.AuthenticationExtensionsPRFInputs) *types.AuthenticatorPRFInputs {
	if in == nil {
		return nil
	}
	out := &types.AuthenticatorPRFInputs{}
	if in.Eval != nil {
		out.Eval = authenticatorPRFValues(*in.Eval)
	}
	if len(in.EvalByCredential) > 0 {
		out.EvalByCredential = make(map[string]types.AuthenticatorPRFValues, len(in.EvalByCredential))
		for id, values := range in.EvalByCredential {
			if converted := authenticatorPRFValues(values); converted != nil {
				out.EvalByCredential[id] = *converted
			}
		}
	}
	if out.Eval == nil && len(out.EvalByCredential) == 0 {
		return nil
	}
	return out
}

func authenticatorPRFValues(in types.AuthenticationExtensionsPRFValues) *types.AuthenticatorPRFValues {
	if len(in.First) != 32 {
		return nil
	}
	var first [32]byte
	copy(first[:], in.First)
	var second *[32]byte
	if len(in.Second) > 0 {
		if len(in.Second) != 32 {
			return nil
		}
		v := [32]byte{}
		copy(v[:], in.Second)
		second = &v
	}
	return &types.AuthenticatorPRFValues{First: first, Second: second}
}

func registrationExtensionOutputs(in *types.AuthenticationExtensionsClientInputs, rk bool, result *RegistrationResult) types.AuthenticationExtensionsClientOutputs {
	var out types.AuthenticationExtensionsClientOutputs
	if in == nil {
		return out
	}
	if in.CredProps != nil && *in.CredProps {
		out.CredProps = &types.CredentialPropertiesOutput{RK: ptr(rk)}
	}
	if in.PRF != nil || in.PRFAlreadyHashed != nil {
		enabled := true
		out.PRF = &types.AuthenticationExtensionsPRFOutputs{Enabled: &enabled}
		if result != nil && result.UnsignedExtensionOutputs != nil && result.UnsignedExtensionOutputs.PRF != nil {
			out.PRF.Enabled = &result.UnsignedExtensionOutputs.PRF.Enabled
			if result.UnsignedExtensionOutputs.PRF.Results != nil {
				out.PRF.Results = webauthnPRFValues(*result.UnsignedExtensionOutputs.PRF.Results)
			}
		}
	}
	return out
}

func authenticationExtensionOutputsFromResult(result *AuthenticationResult) types.AuthenticationExtensionsClientOutputs {
	var out types.AuthenticationExtensionsClientOutputs
	if result == nil || result.UnsignedExtensionOutputs == nil || result.UnsignedExtensionOutputs.PRF == nil {
		return out
	}
	out.PRF = &types.AuthenticationExtensionsPRFOutputs{
		Results: webauthnPRFValues(result.UnsignedExtensionOutputs.PRF.Results),
	}
	return out
}

func webauthnPRFValues(in types.AuthenticatorPRFValues) *types.AuthenticationExtensionsPRFValues {
	out := &types.AuthenticationExtensionsPRFValues{First: types.CloneBytes(in.First[:])}
	if in.Second != nil {
		out.Second = types.CloneBytes(in.Second[:])
	}
	return out
}
