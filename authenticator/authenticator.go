package authenticator

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"sync"

	"github.com/yashikota/passkey-go/types"
)

type Authenticator struct {
	aaguid             types.AAGUID
	store              CredentialStore
	user               UserValidationMethod
	credentialIDLength int
	transports         []types.AuthenticatorTransport
	signatureCounter   bool
	hmacSecret         *HmacSecretConfig
	pinUVAuthToken     types.Bytes
	pinUVAuthProtocol  uint8
	mu                 sync.Mutex
	pendingAssertions  *pendingAssertions
}

type pendingAssertions struct {
	request      types.GetAssertionRequest
	credentials  []*types.Passkey
	next         int
	userVerified bool
}

type Option func(*Authenticator)

func WithCredentialIDLength(n int) Option {
	return func(a *Authenticator) {
		a.credentialIDLength = clampCredentialIDLength(n)
	}
}

func WithTransports(t []types.AuthenticatorTransport) Option {
	return func(a *Authenticator) { a.transports = append([]types.AuthenticatorTransport(nil), t...) }
}

func WithSignatureCounter(enabled bool) Option {
	return func(a *Authenticator) { a.signatureCounter = enabled }
}

func WithHmacSecret(config HmacSecretConfig) Option {
	return func(a *Authenticator) { a.hmacSecret = &config }
}

func WithPINUVAuthToken(token []byte, protocol uint8) Option {
	return func(a *Authenticator) { a.SetPINUVAuthToken(token, protocol) }
}

func New(aaguid types.AAGUID, store CredentialStore, user UserValidationMethod, opts ...Option) *Authenticator {
	if store == nil {
		store = NewMemoryStore()
	}
	if user == nil {
		user = StaticUserValidation{}
	}
	a := &Authenticator{
		aaguid:             aaguid,
		store:              store,
		user:               user,
		credentialIDLength: 32,
		transports:         []types.AuthenticatorTransport{types.AuthenticatorTransportInternal, types.AuthenticatorTransportHybrid},
		pinUVAuthProtocol:  1,
	}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

func (a *Authenticator) Store() CredentialStore { return a.store }
func (a *Authenticator) AAGUID() types.AAGUID   { return a.aaguid }
func (a *Authenticator) Transports() []types.AuthenticatorTransport {
	return append([]types.AuthenticatorTransport(nil), a.transports...)
}

func (a *Authenticator) SetPINUVAuthToken(token []byte, protocol uint8) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pinUVAuthToken = types.CloneBytes(token)
	a.pinUVAuthProtocol = protocol
}

func (a *Authenticator) GetInfo(ctx context.Context) (*types.GetInfoResponse, error) {
	extensions := []types.GetInfoExtension{}
	if a.hmacSecret != nil {
		extensions = append(extensions, types.GetInfoExtensionHmacSecret, types.GetInfoExtensionPRF)
	}
	storeInfo, err := a.store.Info(ctx)
	if err != nil {
		return nil, err
	}
	return &types.GetInfoResponse{
		Versions:   []string{string(types.GetInfoVersionFIDO2_1)},
		Extensions: extensions,
		AAGUID:     a.aaguid,
		Options: types.GetInfoOptions{
			PlatformDevice:   true,
			ResidentKey:      storeInfo.Discoverability != DiscoverabilityUnsupported,
			UserPresence:     true,
			UserVerification: true,
			ClientPIN:        len(a.pinUVAuthToken) > 0,
		},
		Transports: a.Transports(),
	}, nil
}

func (a *Authenticator) MakeCredential(ctx context.Context, req types.MakeCredentialRequest) (*types.MakeCredentialResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.RP.ID == nil || *req.RP.ID == "" {
		return nil, types.NewCTAP2Error(types.CTAP2ErrInvalidParameter, "rp id is required")
	}
	alg, ok := selectAlgorithm(req.PubKeyCredParams)
	if !ok {
		return nil, types.NewCTAP2Error(types.CTAP2ErrUnsupportedAlg, "no supported algorithm in pubKeyCredParams")
	}
	storeInfo, err := a.store.Info(ctx)
	if err != nil {
		return nil, err
	}
	if req.Options.ResidentKey && storeInfo.Discoverability == DiscoverabilityUnsupported {
		return nil, types.NewCTAP2Error(types.CTAP2ErrUnsupportedOption, "resident keys are not supported")
	}
	if len(req.ExcludeList) > 0 {
		existing, err := a.store.FindCredentials(ctx, *req.RP.ID, req.ExcludeList)
		if err != nil {
			return nil, err
		}
		if len(existing) > 0 {
			return nil, types.NewCTAP2Error(types.CTAP2ErrCredentialExcluded, "credential is excluded")
		}
	}
	check, err := a.user.CheckUser(ctx, UserValidationHint{
		RPID:        *req.RP.ID,
		UserName:    req.User.Name,
		UserDisplay: req.User.DisplayName,
		Operation:   "makeCredential",
	})
	if err != nil {
		return nil, err
	}
	if !check.UserPresent {
		return nil, types.NewCTAP2Error(types.CTAP2ErrOperationDenied, "user presence denied")
	}
	pinUVVerified, err := a.verifyPinUVAuth(req.ClientDataHash, req.PinAuth, req.PinProtocol)
	if err != nil {
		return nil, err
	}
	check.UserVerified = check.UserVerified || pinUVVerified
	if req.Options.UserVerification && !check.UserVerified {
		return nil, types.NewCTAP2Error(types.CTAP2ErrOperationDenied, "user verification required")
	}
	privateDER, cosePublic, err := generateKeyPair(alg)
	if err != nil {
		return nil, err
	}
	credentialID, err := randomBytes(a.credentialIDLength)
	if err != nil {
		return nil, err
	}
	discoverable := isCredentialDiscoverable(storeInfo.Discoverability, req.Options.ResidentKey)
	passkey := &types.Passkey{
		CredentialID: credentialID,
		RPID:         *req.RP.ID,
		User:         req.User,
		PublicKey:    cosePublic,
		PrivateKey:   privateDER,
		Algorithm:    alg,
		Discoverable: discoverable,
		Transports:   append([]types.AuthenticatorTransport(nil), a.transports...),
	}
	if a.hmacSecret != nil {
		stored, err := a.hmacSecret.newStoredSecret(req.Extensions != nil)
		if err != nil {
			return nil, err
		}
		passkey.Extensions.HmacSecret = stored
	}
	unsignedExtensions := a.makeCredentialExtensionOutputs(req.Extensions, passkey, check.UserVerified)
	if err := a.store.SaveCredential(ctx, passkey); err != nil {
		return nil, err
	}
	flags := types.FlagUserPresent | types.FlagAttestedCredentialData
	if check.UserVerified {
		flags |= types.FlagUserVerified
	}
	authData := types.NewAuthenticatorData(*req.RP.ID, flags, 0)
	authData.AttestedCredentialData = &types.AttestedCredentialData{
		AAGUID:              a.aaguid,
		CredentialID:        credentialID,
		CredentialPublicKey: cosePublic,
	}
	authDataBytes := authData.Bytes()
	return &types.MakeCredentialResponse{
		Format:                   "none",
		AuthenticatorData:        authDataBytes,
		AttestationStatement:     map[string]any{},
		CredentialID:             credentialID,
		PublicKey:                cosePublic,
		UnsignedExtensionOutputs: unsignedExtensions,
	}, nil
}

func (a *Authenticator) GetAssertion(ctx context.Context, req types.GetAssertionRequest) (*types.GetAssertionResponse, error) {
	a.mu.Lock()
	a.pendingAssertions = nil
	a.mu.Unlock()
	if req.RPID == "" {
		return nil, types.NewCTAP2Error(types.CTAP2ErrInvalidParameter, "rp id is required")
	}
	credentials, err := a.store.FindCredentials(ctx, req.RPID, req.AllowList)
	if err != nil {
		return nil, err
	}
	if len(credentials) == 0 {
		return nil, types.NewCTAP2Error(types.CTAP2ErrNoCredentials, "no matching credentials")
	}
	passkey := credentials[0]
	check, err := a.user.CheckUser(ctx, UserValidationHint{
		RPID:        req.RPID,
		UserName:    passkey.User.Name,
		UserDisplay: passkey.User.DisplayName,
		Operation:   "getAssertion",
	})
	if err != nil {
		return nil, err
	}
	if !check.UserPresent {
		return nil, types.NewCTAP2Error(types.CTAP2ErrOperationDenied, "user presence denied")
	}
	pinUVVerified, err := a.verifyPinUVAuth(req.ClientDataHash, req.PinAuth, req.PinProtocol)
	if err != nil {
		return nil, err
	}
	check.UserVerified = check.UserVerified || pinUVVerified
	if req.Options.UserVerification && !check.UserVerified {
		return nil, types.NewCTAP2Error(types.CTAP2ErrOperationDenied, "user verification required")
	}
	n := uint32(len(credentials))
	resp, err := a.assertionResponse(ctx, req, passkey, check.UserVerified)
	if err != nil {
		return nil, err
	}
	resp.NumberOfCredentials = &n
	if len(credentials) > 1 {
		a.mu.Lock()
		a.pendingAssertions = &pendingAssertions{
			request:      req,
			credentials:  credentials,
			next:         1,
			userVerified: check.UserVerified,
		}
		a.mu.Unlock()
	}
	return resp, nil
}

func (a *Authenticator) GetNextAssertion(ctx context.Context) (*types.GetAssertionResponse, error) {
	a.mu.Lock()
	pending := a.pendingAssertions
	if pending == nil || pending.next >= len(pending.credentials) {
		a.pendingAssertions = nil
		a.mu.Unlock()
		return nil, types.NewCTAP2Error(types.CTAP2ErrNotAllowed, "no pending assertions")
	}
	req := pending.request
	passkey := pending.credentials[pending.next]
	pending.next++
	if pending.next >= len(pending.credentials) {
		a.pendingAssertions = nil
	}
	uv := pending.userVerified
	a.mu.Unlock()
	return a.assertionResponse(ctx, req, passkey, uv)
}

func (a *Authenticator) assertionResponse(ctx context.Context, req types.GetAssertionRequest, passkey *types.Passkey, userVerified bool) (*types.GetAssertionResponse, error) {
	if a.signatureCounter {
		passkey.SignCount++
	}
	flags := types.FlagUserPresent
	if userVerified {
		flags |= types.FlagUserVerified
	}
	authData := types.NewAuthenticatorData(req.RPID, flags, passkey.SignCount).Bytes()
	signature, err := signWithKey(passkey.Algorithm, passkey.PrivateKey, authData, req.ClientDataHash)
	if err != nil {
		return nil, err
	}
	if err := a.store.UpdateCredential(ctx, passkey); err != nil {
		return nil, err
	}
	unsignedExtensions := a.getAssertionExtensionOutputs(req.Extensions, passkey, userVerified)
	return &types.GetAssertionResponse{
		Credential: &types.PublicKeyCredentialDescriptor{
			Type:       types.PublicKeyCredentialTypePublicKey,
			ID:         passkey.CredentialID,
			Transports: append([]types.AuthenticatorTransport(nil), passkey.Transports...),
		},
		AuthenticatorData:        authData,
		Signature:                signature,
		User:                     &passkey.User,
		UnsignedExtensionOutputs: unsignedExtensions,
	}, nil
}

func (a *Authenticator) makeCredentialExtensionOutputs(ext *types.MakeCredentialExtensionInputs, passkey *types.Passkey, uv bool) *types.MakeCredentialUnsignedExtensionOutputs {
	if ext == nil || ext.PRF == nil {
		return nil
	}
	out := &types.MakeCredentialUnsignedExtensionOutputs{PRF: &types.AuthenticatorPRFMakeOutputs{Enabled: passkey.Extensions.HmacSecret != nil}}
	if a.hmacSecret != nil && a.hmacSecret.MakeCredentialOutput && ext.PRF.Eval != nil && passkey.Extensions.HmacSecret != nil {
		if values, ok := types.CalculateHmacSecret(*passkey.Extensions.HmacSecret, *ext.PRF.Eval, uv); ok {
			out.PRF.Results = &values
		}
	}
	return out
}

func (a *Authenticator) getAssertionExtensionOutputs(ext *types.GetAssertionExtensionInputs, passkey *types.Passkey, uv bool) *types.GetAssertionUnsignedExtensionOutputs {
	if ext == nil || ext.PRF == nil || ext.PRF.Eval == nil || passkey.Extensions.HmacSecret == nil {
		return nil
	}
	values, ok := types.CalculateHmacSecret(*passkey.Extensions.HmacSecret, *ext.PRF.Eval, uv)
	if !ok {
		return nil
	}
	return &types.GetAssertionUnsignedExtensionOutputs{PRF: &types.AuthenticatorPRFGetOutputs{Results: values}}
}

// selectAlgorithm chooses the best supported algorithm from the credential parameters.
// ES256 is preferred; EdDSA is accepted as a fallback. An empty list defaults to ES256.
func selectAlgorithm(params []types.PublicKeyCredentialParameters) (types.COSEAlgorithmIdentifier, bool) {
	if len(params) == 0 {
		return types.COSEAlgES256, true
	}
	hasEdDSA := false
	for _, p := range params {
		if p.Type != types.PublicKeyCredentialTypePublicKey {
			continue
		}
		if p.Alg == types.COSEAlgES256 {
			return types.COSEAlgES256, true
		}
		if p.Alg == types.COSEAlgEdDSA {
			hasEdDSA = true
		}
	}
	if hasEdDSA {
		return types.COSEAlgEdDSA, true
	}
	return 0, false
}

func generateKeyPair(alg types.COSEAlgorithmIdentifier) (privateDER, cosePublic types.Bytes, err error) {
	switch alg {
	case types.COSEAlgEdDSA:
		_, privateDER, cosePublic, err = types.GenerateEd25519Key()
	default:
		_, privateDER, cosePublic, err = types.GenerateP256Key()
	}
	return
}

func signWithKey(alg types.COSEAlgorithmIdentifier, privateDER, authData, clientDataHash []byte) (types.Bytes, error) {
	switch alg {
	case types.COSEAlgEdDSA:
		key, err := types.ParseEd25519PrivateKey(privateDER)
		if err != nil {
			return nil, err
		}
		return types.SignEdDSA(key, authData, clientDataHash)
	default:
		key, err := types.ParseP256PrivateKey(privateDER)
		if err != nil {
			return nil, err
		}
		return types.SignES256(key, authData, clientDataHash)
	}
}

func (a *Authenticator) verifyPinUVAuth(clientDataHash, pinAuth []byte, protocol *uint8) (bool, error) {
	if len(pinAuth) == 0 {
		return false, nil
	}
	if protocol == nil {
		return false, types.NewCTAP2Error(types.CTAP2ErrPinAuthInvalid, "pin protocol is required")
	}
	a.mu.Lock()
	token := types.CloneBytes(a.pinUVAuthToken)
	supportedProtocol := a.pinUVAuthProtocol
	a.mu.Unlock()
	if len(token) == 0 {
		return false, types.NewCTAP2Error(types.CTAP2ErrPinNotSet, "pin/uv auth token is not set")
	}
	if *protocol != supportedProtocol || *protocol == 0 {
		return false, types.NewCTAP2Error(types.CTAP2ErrPinAuthInvalid, "unsupported pin/uv auth protocol")
	}
	if len(clientDataHash) == 0 {
		return false, types.NewCTAP2Error(types.CTAP2ErrInvalidParameter, "client data hash is required")
	}
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(clientDataHash)
	expected := mac.Sum(nil)[:16]
	if !hmac.Equal(pinAuth, expected) {
		return false, types.NewCTAP2Error(types.CTAP2ErrPinAuthInvalid, "invalid pin/uv auth parameter")
	}
	return true, nil
}

func randomBytes(n int) (types.Bytes, error) {
	if n <= 0 {
		return nil, errors.New("length must be positive")
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, out); err != nil {
		return nil, err
	}
	return out, nil
}

func clampCredentialIDLength(n int) int {
	const (
		minCredentialIDLength = 16
		maxCredentialIDLength = 64
	)
	if n < minCredentialIDLength {
		return minCredentialIDLength
	}
	if n > maxCredentialIDLength {
		return maxCredentialIDLength
	}
	return n
}

func isCredentialDiscoverable(support DiscoverabilitySupport, requested bool) bool {
	switch support {
	case DiscoverabilityUnsupported:
		return false
	case DiscoverabilityRequired:
		return true
	default:
		return requested
	}
}

func CredentialIDString(id []byte) string {
	return base64.RawURLEncoding.EncodeToString(id)
}

func sameCredentialID(a, b []byte) bool {
	return bytes.Equal(a, b)
}
