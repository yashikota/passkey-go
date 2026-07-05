package client

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/yashikota/passkey-go/authenticator"
	"github.com/yashikota/passkey-go/publicsuffix"
	"github.com/yashikota/passkey-go/types"
)

const (
	minCeremonyTimeout = 300_000 * time.Millisecond
	maxCeremonyTimeout = 600_000 * time.Millisecond
)

type Client struct {
	authenticator                 *authenticator.Authenticator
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

func New(auth *authenticator.Authenticator, opts ...Option) *Client {
	c := &Client{
		authenticator:                 auth,
		userVerificationWhenPreferred: true,
		tldProvider:                   publicsuffix.NewProvider(),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func (c *Client) Authenticator() *authenticator.Authenticator { return c.authenticator }

func (c *Client) Register(ctx context.Context, origin *url.URL, opts types.CredentialCreationOptions, data ClientData) (*types.CreatedPublicKeyCredential, error) {
	if c.authenticator == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorInvalidState, "authenticator is nil")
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
	authInfo, err := c.authenticator.GetInfo(ctx)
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
	rk := wantsResidentKey(opts.PublicKey.AuthenticatorSelection, authInfo.Options.ResidentKey)
	req := types.MakeCredentialRequest{
		ClientDataHash:   clientDataHash,
		RP:               types.PublicKeyCredentialRpEntity{ID: &rpID, Name: opts.PublicKey.RP.Name},
		User:             opts.PublicKey.User,
		PubKeyCredParams: opts.PublicKey.PubKeyCredParams,
		ExcludeList:      opts.PublicKey.ExcludeCredentials,
		Extensions:       registrationExtensions(opts.PublicKey.Extensions),
		Options: types.MakeCredentialOptions{
			ResidentKey:      rk,
			UserPresence:     true,
			UserVerification: uv,
		},
	}
	resp, err := c.authenticator.MakeCredential(ctx, req)
	if err != nil {
		return nil, err
	}
	return &types.CreatedPublicKeyCredential{
		ID:    base64.RawURLEncoding.EncodeToString(resp.CredentialID),
		RawID: resp.CredentialID,
		Type:  types.PublicKeyCredentialTypePublicKey,
		Response: types.AuthenticatorAttestationResponse{
			ClientDataJSON:     clientDataJSON,
			AttestationObject:  types.CBORAttestationObject(resp.Format, resp.AuthenticatorData, resp.AttestationStatement),
			AuthenticatorData:  resp.AuthenticatorData,
			PublicKey:          resp.PublicKey,
			PublicKeyAlgorithm: types.COSEAlgES256,
			Transports:         append([]types.AuthenticatorTransport(nil), c.authenticator.Transports()...),
		},
		AuthenticatorAttachment: ptr(types.AuthenticatorAttachmentPlatform),
		ClientExtensionResults:  registrationExtensionOutputs(opts.PublicKey.Extensions, req.Options.ResidentKey, resp),
	}, nil
}

func (c *Client) Authenticate(ctx context.Context, origin *url.URL, opts types.CredentialRequestOptions, mediation *types.CredentialMediationRequirement) (*types.AuthenticatedPublicKeyCredential, error) {
	if c.authenticator == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorInvalidState, "authenticator is nil")
	}
	_ = mediation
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
	req := types.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: hash[:],
		AllowList:      opts.PublicKey.AllowCredentials,
		Extensions:     authenticationExtensions(opts.PublicKey.Extensions, opts.PublicKey.AllowCredentials),
		Options: types.GetAssertionOptions{
			UserPresence: true,
			UserVerification: opts.PublicKey.UserVerification == types.UserVerificationRequired ||
				(opts.PublicKey.UserVerification == types.UserVerificationPreferred && c.userVerificationWhenPreferred),
		},
	}
	resp, err := c.authenticator.GetAssertion(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.Credential == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorUnknown, "authenticator did not return credential")
	}
	return &types.AuthenticatedPublicKeyCredential{
		ID:    base64.RawURLEncoding.EncodeToString(resp.Credential.ID),
		RawID: resp.Credential.ID,
		Type:  types.PublicKeyCredentialTypePublicKey,
		Response: types.AuthenticatorAssertionResponse{
			ClientDataJSON:    clientDataJSON,
			AuthenticatorData: resp.AuthenticatorData,
			Signature:         resp.Signature,
			UserHandle:        userHandle(resp.User),
		},
		AuthenticatorAttachment: ptr(types.AuthenticatorAttachmentPlatform),
		ClientExtensionResults:  authenticationExtensionOutputs(resp),
	}, nil
}

func (c *Client) RegisterAndroid(ctx context.Context, link *UnverifiedAssetLink, opts types.CredentialCreationOptions, data ClientData) (*types.CreatedPublicKeyCredential, error) {
	if c.authenticator == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorInvalidState, "authenticator is nil")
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
	authInfo, err := c.authenticator.GetInfo(ctx)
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
	rk := wantsResidentKey(opts.PublicKey.AuthenticatorSelection, authInfo.Options.ResidentKey)
	req := types.MakeCredentialRequest{
		ClientDataHash:   clientDataHash,
		RP:               types.PublicKeyCredentialRpEntity{ID: &rpID, Name: opts.PublicKey.RP.Name},
		User:             opts.PublicKey.User,
		PubKeyCredParams: opts.PublicKey.PubKeyCredParams,
		ExcludeList:      opts.PublicKey.ExcludeCredentials,
		Extensions:       registrationExtensions(opts.PublicKey.Extensions),
		Options: types.MakeCredentialOptions{
			ResidentKey:      rk,
			UserPresence:     true,
			UserVerification: uv,
		},
	}
	resp, err := c.authenticator.MakeCredential(ctx, req)
	if err != nil {
		return nil, err
	}
	return &types.CreatedPublicKeyCredential{
		ID:    base64.RawURLEncoding.EncodeToString(resp.CredentialID),
		RawID: resp.CredentialID,
		Type:  types.PublicKeyCredentialTypePublicKey,
		Response: types.AuthenticatorAttestationResponse{
			ClientDataJSON:     clientDataJSON,
			AttestationObject:  types.CBORAttestationObject(resp.Format, resp.AuthenticatorData, resp.AttestationStatement),
			AuthenticatorData:  resp.AuthenticatorData,
			PublicKey:          resp.PublicKey,
			PublicKeyAlgorithm: types.COSEAlgES256,
			Transports:         append([]types.AuthenticatorTransport(nil), c.authenticator.Transports()...),
		},
		AuthenticatorAttachment: ptr(types.AuthenticatorAttachmentPlatform),
		ClientExtensionResults:  registrationExtensionOutputs(opts.PublicKey.Extensions, req.Options.ResidentKey, resp),
	}, nil
}

func (c *Client) AuthenticateAndroid(ctx context.Context, link *UnverifiedAssetLink, opts types.CredentialRequestOptions, mediation *types.CredentialMediationRequirement) (*types.AuthenticatedPublicKeyCredential, error) {
	if c.authenticator == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorInvalidState, "authenticator is nil")
	}
	_ = mediation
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
	req := types.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: hash[:],
		AllowList:      opts.PublicKey.AllowCredentials,
		Extensions:     authenticationExtensions(opts.PublicKey.Extensions, opts.PublicKey.AllowCredentials),
		Options: types.GetAssertionOptions{
			UserPresence: true,
			UserVerification: opts.PublicKey.UserVerification == types.UserVerificationRequired ||
				(opts.PublicKey.UserVerification == types.UserVerificationPreferred && c.userVerificationWhenPreferred),
		},
	}
	resp, err := c.authenticator.GetAssertion(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.Credential == nil {
		return nil, types.NewWebAuthnError(types.WebAuthnErrorUnknown, "authenticator did not return credential")
	}
	return &types.AuthenticatedPublicKeyCredential{
		ID:    base64.RawURLEncoding.EncodeToString(resp.Credential.ID),
		RawID: resp.Credential.ID,
		Type:  types.PublicKeyCredentialTypePublicKey,
		Response: types.AuthenticatorAssertionResponse{
			ClientDataJSON:    clientDataJSON,
			AuthenticatorData: resp.AuthenticatorData,
			Signature:         resp.Signature,
			UserHandle:        userHandle(resp.User),
		},
		AuthenticatorAttachment: ptr(types.AuthenticatorAttachmentPlatform),
		ClientExtensionResults:  authenticationExtensionOutputs(resp),
	}, nil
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

func userHandle(user *types.PublicKeyCredentialUserEntity) types.Bytes {
	if user == nil {
		return nil
	}
	return user.ID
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

func registrationExtensionOutputs(in *types.AuthenticationExtensionsClientInputs, rk bool, resp *types.MakeCredentialResponse) types.AuthenticationExtensionsClientOutputs {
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
		if resp != nil && resp.UnsignedExtensionOutputs != nil && resp.UnsignedExtensionOutputs.PRF != nil {
			out.PRF.Enabled = &resp.UnsignedExtensionOutputs.PRF.Enabled
			if resp.UnsignedExtensionOutputs.PRF.Results != nil {
				out.PRF.Results = webauthnPRFValues(*resp.UnsignedExtensionOutputs.PRF.Results)
			}
		}
	}
	return out
}

func authenticationExtensionOutputs(resp *types.GetAssertionResponse) types.AuthenticationExtensionsClientOutputs {
	var out types.AuthenticationExtensionsClientOutputs
	if resp == nil || resp.UnsignedExtensionOutputs == nil || resp.UnsignedExtensionOutputs.PRF == nil {
		return out
	}
	out.PRF = &types.AuthenticationExtensionsPRFOutputs{
		Results: webauthnPRFValues(resp.UnsignedExtensionOutputs.PRF.Results),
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
