package client

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/yashikota/passkey-go/authenticator"
	"github.com/yashikota/passkey-go/types"
)

func TestRegisterThenAuthenticate(t *testing.T) {
	ctx := context.Background()
	auth := authenticator.New(types.EmptyAAGUID(), authenticator.NewMemoryStore(), authenticator.StaticUserValidation{})
	c := New(NewCTAP2Backend(auth))
	origin := mustURL(t, "https://login.example.com")
	rpID := "example.com"
	reg, err := c.Register(ctx, origin, types.CredentialCreationOptions{
		PublicKey: types.PublicKeyCredentialCreationOptions{
			RP:        types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
			User:      types.PublicKeyCredentialUserEntity{ID: []byte("user-1"), Name: "user", DisplayName: "User"},
			Challenge: []byte("register-challenge"),
			PubKeyCredParams: []types.PublicKeyCredentialParameters{{
				Type: types.PublicKeyCredentialTypePublicKey,
				Alg:  types.COSEAlgES256,
			}},
			Attestation: types.AttestationNone,
		},
	}, DefaultClientData{})
	if err != nil {
		t.Fatal(err)
	}
	if reg.ID == "" || len(reg.RawID) == 0 || len(reg.Response.AttestationObject) == 0 {
		t.Fatalf("incomplete registration response: %#v", reg)
	}
	got, err := c.Authenticate(ctx, origin, types.CredentialRequestOptions{
		PublicKey: types.PublicKeyCredentialRequestOptions{
			Challenge: []byte("auth-challenge"),
			RPID:      &rpID,
			AllowCredentials: []types.PublicKeyCredentialDescriptor{{
				Type: types.PublicKeyCredentialTypePublicKey,
				ID:   reg.RawID,
			}},
			UserVerification: types.UserVerificationPreferred,
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != reg.ID {
		t.Fatalf("credential id mismatch: got %q want %q", got.ID, reg.ID)
	}
	if len(got.Response.Signature) == 0 || len(got.Response.AuthenticatorData) == 0 {
		t.Fatalf("incomplete assertion response: %#v", got.Response)
	}
}

func TestRejectsInvalidRPID(t *testing.T) {
	c := New(NewCTAP2Backend(authenticator.New(types.EmptyAAGUID(), nil, nil)))
	origin := mustURL(t, "https://login.example.com")
	badRPID := "evil.com"
	_, err := c.Register(context.Background(), origin, types.CredentialCreationOptions{
		PublicKey: types.PublicKeyCredentialCreationOptions{
			RP:        types.PublicKeyCredentialRpEntity{ID: &badRPID, Name: "Evil"},
			User:      types.PublicKeyCredentialUserEntity{ID: []byte("u"), Name: "u", DisplayName: "U"},
			Challenge: []byte("challenge"),
		},
	}, nil)
	if err == nil {
		t.Fatal("expected rp id validation error")
	}
}

func TestRegisterUsesCustomClientDataHashAndPRFOutput(t *testing.T) {
	ctx := context.Background()
	auth := authenticator.New(
		types.EmptyAAGUID(),
		authenticator.NewMemoryStore(),
		authenticator.StaticUserValidation{},
		authenticator.WithHmacSecret(authenticator.NewHmacSecretWithoutUV().EnableOnMakeCredential()),
	)
	c := New(NewCTAP2Backend(auth))
	origin := mustURL(t, "https://example.com")
	rpID := "example.com"
	credProps := true
	first := make([]byte, 32)
	for i := range first {
		first[i] = byte(i)
	}
	created, err := c.Register(ctx, origin, types.CredentialCreationOptions{
		PublicKey: types.PublicKeyCredentialCreationOptions{
			RP:        types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
			User:      types.PublicKeyCredentialUserEntity{ID: []byte("user-1"), Name: "user", DisplayName: "User"},
			Challenge: []byte("register-challenge"),
			PubKeyCredParams: []types.PublicKeyCredentialParameters{{
				Type: types.PublicKeyCredentialTypePublicKey,
				Alg:  types.COSEAlgES256,
			}},
			Extensions: &types.AuthenticationExtensionsClientInputs{
				CredProps: &credProps,
				PRF: &types.AuthenticationExtensionsPRFInputs{
					Eval: &types.AuthenticationExtensionsPRFValues{First: first},
				},
			},
		},
	}, DefaultClientDataWithCustomHash{ClientDataHash: bytesN(32, 9)})
	if err != nil {
		t.Fatal(err)
	}
	if created.ClientExtensionResults.CredProps == nil || created.ClientExtensionResults.CredProps.RK == nil {
		t.Fatalf("missing credProps output: %#v", created.ClientExtensionResults)
	}
	if created.ClientExtensionResults.PRF == nil || created.ClientExtensionResults.PRF.Results == nil {
		t.Fatalf("missing prf output: %#v", created.ClientExtensionResults)
	}
}

func TestRegisterResidentKeyPreferredUsesAuthenticatorCapability(t *testing.T) {
	ctx := context.Background()
	store := nonDiscoverableStore{MemoryStore: authenticator.NewMemoryStore()}
	auth := authenticator.New(types.EmptyAAGUID(), store, authenticator.StaticUserValidation{})
	c := New(NewCTAP2Backend(auth))
	origin := mustURL(t, "https://example.com")
	rpID := "example.com"
	preferred := types.ResidentKeyPreferred
	created, err := c.Register(ctx, origin, types.CredentialCreationOptions{
		PublicKey: types.PublicKeyCredentialCreationOptions{
			RP:        types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
			User:      types.PublicKeyCredentialUserEntity{ID: []byte("user-1"), Name: "user", DisplayName: "User"},
			Challenge: []byte("register-challenge"),
			PubKeyCredParams: []types.PublicKeyCredentialParameters{{
				Type: types.PublicKeyCredentialTypePublicKey,
				Alg:  types.COSEAlgES256,
			}},
			AuthenticatorSelection: &types.AuthenticatorSelectionCriteria{
				ResidentKey: &preferred,
			},
		},
	}, DefaultClientData{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Authenticate(ctx, origin, types.CredentialRequestOptions{
		PublicKey: types.PublicKeyCredentialRequestOptions{
			Challenge: []byte("auth-challenge"),
			RPID:      &rpID,
		},
	}, nil); err == nil {
		t.Fatal("expected non-discoverable credential to require allowCredentials")
	}
	if _, err := c.Authenticate(ctx, origin, types.CredentialRequestOptions{
		PublicKey: types.PublicKeyCredentialRequestOptions{
			Challenge: []byte("auth-challenge"),
			RPID:      &rpID,
			AllowCredentials: []types.PublicKeyCredentialDescriptor{{
				Type: types.PublicKeyCredentialTypePublicKey,
				ID:   created.RawID,
			}},
		},
	}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestRelatedOriginsFetcherAllowsDifferentRegistrableDomain(t *testing.T) {
	c := New(NewCTAP2Backend(authenticator.New(types.EmptyAAGUID(), nil, nil)), WithRelatedOriginFetcher(staticRelatedFetcher{
		origins: []string{"https://login.example.net"},
		final:   mustURL(t, "https://example.com/.well-known/webauthn"),
	}))
	origin := mustURL(t, "https://login.example.net")
	rpID := "example.com"
	got, err := c.registrationRPID(context.Background(), origin, &rpID)
	if err != nil {
		t.Fatal(err)
	}
	if got != rpID {
		t.Fatalf("rp id mismatch: got %q", got)
	}
}

func TestCustomTLDProviderIsUsed(t *testing.T) {
	c := New(NewCTAP2Backend(authenticator.New(types.EmptyAAGUID(), nil, nil)), WithTLDProvider(staticTLDProvider{}))
	origin := mustURL(t, "https://service.example.internal")
	rpID := "example.internal"
	got, err := c.registrationRPID(context.Background(), origin, &rpID)
	if err != nil {
		t.Fatal(err)
	}
	if got != rpID {
		t.Fatalf("rp id mismatch: got %q", got)
	}
}

func TestValidAndroidFingerprint(t *testing.T) {
	fp := "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	got, err := ValidFingerprint(fp)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 32 {
		t.Fatalf("unexpected fingerprint length %d", len(got))
	}
}

func TestAndroidAssetLinkValidationAndCeremony(t *testing.T) {
	ctx := context.Background()
	fp := "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	assetURL := mustURL(t, "https://example.com/.well-known/assetlinks.json")
	link, err := NewUnverifiedAssetLink("com.example.app", fp, "example.com", assetURL)
	if err != nil {
		t.Fatal(err)
	}
	fetcher := staticAssetLinkFetcher{statements: []AndroidAssetLinkStatement{{
		Relation: []string{"delegate_permission/common.get_login_creds"},
		Target: AndroidAssetLinkTarget{
			Namespace:              "android_app",
			PackageName:            "com.example.app",
			SHA256CertFingerprints: []string{fp},
		},
	}}}
	auth := authenticator.New(types.EmptyAAGUID(), authenticator.NewMemoryStore(), authenticator.StaticUserValidation{})
	c := New(NewCTAP2Backend(auth), WithAssetLinkFetcher(fetcher))
	rpID := "example.com"
	created, err := c.RegisterAndroid(ctx, link, types.CredentialCreationOptions{
		PublicKey: types.PublicKeyCredentialCreationOptions{
			RP:        types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
			User:      types.PublicKeyCredentialUserEntity{ID: []byte("android-user"), Name: "android", DisplayName: "Android"},
			Challenge: []byte("android-register"),
			PubKeyCredParams: []types.PublicKeyCredentialParameters{{
				Type: types.PublicKeyCredentialTypePublicKey,
				Alg:  types.COSEAlgES256,
			}},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := c.AuthenticateAndroid(ctx, link, types.CredentialRequestOptions{
		PublicKey: types.PublicKeyCredentialRequestOptions{
			Challenge: []byte("android-auth"),
			RPID:      &rpID,
			AllowCredentials: []types.PublicKeyCredentialDescriptor{{
				Type: types.PublicKeyCredentialTypePublicKey,
				ID:   created.RawID,
			}},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if assertion.ID != created.ID {
		t.Fatalf("credential mismatch: got %q want %q", assertion.ID, created.ID)
	}
	if got := string(assertion.Response.ClientDataJSON); !strings.Contains(got, "android:apk-key-hash:") {
		t.Fatalf("client data origin is not android: %s", got)
	}
}

func TestAndroidAssetLinkValidationRejectsMissingStatement(t *testing.T) {
	fp := "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	link, err := NewUnverifiedAssetLink("com.example.app", fp, "example.com", mustURL(t, "https://example.com/.well-known/assetlinks.json"))
	if err != nil {
		t.Fatal(err)
	}
	err = link.Validate(context.Background(), staticAssetLinkFetcher{statements: []AndroidAssetLinkStatement{{
		Target: AndroidAssetLinkTarget{
			Namespace:              "android_app",
			PackageName:            "com.example.other",
			SHA256CertFingerprints: []string{fp},
		},
	}}})
	if err == nil {
		t.Fatal("expected asset link validation failure")
	}
}

func TestHTTPAssetLinkFetcher(t *testing.T) {
	fp := "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/assetlinks.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{
			"relation":["delegate_permission/common.get_login_creds"],
			"target":{
				"namespace":"android_app",
				"package_name":"com.example.app",
				"sha256_cert_fingerprints":["%s"]
			}
		}]`, fp)
	}))
	defer server.Close()
	assetURL := mustURL(t, server.URL+"/.well-known/assetlinks.json")
	link, err := NewUnverifiedAssetLink("com.example.app", fp, "example.com", assetURL)
	if err != nil {
		t.Fatal(err)
	}
	err = link.Validate(context.Background(), HTTPAssetLinkFetcher{Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
}

type staticRelatedFetcher struct {
	origins []string
	final   *url.URL
}

type nonDiscoverableStore struct {
	*authenticator.MemoryStore
}

func (s nonDiscoverableStore) Info(context.Context) (authenticator.StoreInfo, error) {
	return authenticator.StoreInfo{Discoverability: authenticator.DiscoverabilityUnsupported}, nil
}

func (s staticRelatedFetcher) FetchRelatedOrigins(context.Context, *url.URL) (*RelatedOriginResponse, error) {
	return &RelatedOriginResponse{Payload: types.WellKnown{Origins: s.origins}, FinalURL: s.final}, nil
}

type staticTLDProvider struct{}

func (staticTLDProvider) EffectiveTLDPlusOne(host string) (string, error) {
	return host, nil
}

type staticAssetLinkFetcher struct {
	statements []AndroidAssetLinkStatement
	err        error
}

func (s staticAssetLinkFetcher) FetchAssetLinks(context.Context, *url.URL) ([]AndroidAssetLinkStatement, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.statements, nil
}

func bytesN(n int, v byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = v
	}
	return out
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
