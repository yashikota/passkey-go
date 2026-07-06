package bio_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"

	biolib "github.com/yashikota/bio"
	bioadapter "github.com/yashikota/passkey-go/bio"
	"github.com/yashikota/passkey-go/client"
	"github.com/yashikota/passkey-go/types"
)

// mockAuth is a minimal bio.Authenticator implementation for testing.
type mockAuth struct {
	info      biolib.BiometryInfo
	makeErr   error
	assertErr error
}

func (m *mockAuth) Available(_ context.Context) (biolib.BiometryInfo, error) {
	return m.info, nil
}

func (m *mockAuth) MakeCredential(_ context.Context, opts biolib.MakeCredentialOptions) (*biolib.Credential, error) {
	if m.makeErr != nil {
		return nil, m.makeErr
	}
	clientDataJSON, _ := buildTestClientDataJSON("webauthn.create", "https://"+opts.RP.ID, opts.Challenge)
	authData := buildTestAuthData(opts.RP.ID)
	return &biolib.Credential{
		ID:                []byte("test-credential-id"),
		PublicKey:         []byte("test-public-key"),
		AuthenticatorData: authData,
		ClientDataJSON:    clientDataJSON,
		AttestationObject: []byte("test-attestation"),
		Transport:         []string{"internal"},
	}, nil
}

func (m *mockAuth) GetAssertion(_ context.Context, opts biolib.GetAssertionOptions) (*biolib.Assertion, error) {
	if m.assertErr != nil {
		return nil, m.assertErr
	}
	clientDataJSON, _ := buildTestClientDataJSON("webauthn.get", "https://"+opts.RPID, opts.Challenge)
	authData := buildTestAuthData(opts.RPID)
	signature := []byte("test-signature")
	return &biolib.Assertion{
		CredentialID:      []byte("test-credential-id"),
		AuthenticatorData: authData,
		Signature:         signature,
		UserHandle:        []byte("test-user"),
		ClientDataJSON:    clientDataJSON,
	}, nil
}

func buildTestClientDataJSON(typ, origin string, challenge []byte) ([]byte, error) {
	import64 := func(b []byte) string {
		const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		_ = table
		return string(b) // simplified for test
	}
	_ = import64
	type cd struct {
		Type      string `json:"type"`
		Challenge []byte `json:"challenge"`
		Origin    string `json:"origin"`
	}
	return json.Marshal(cd{Type: typ, Challenge: challenge, Origin: origin})
}

func buildTestAuthData(rpID string) []byte {
	hash := sha256.Sum256([]byte(rpID))
	data := make([]byte, 37)
	copy(data[:32], hash[:])
	data[32] = 0x05 // UP | UV flags
	return data
}

func TestAdapterGetInfo(t *testing.T) {
	adapter := bioadapter.New(&mockAuth{
		info: biolib.BiometryInfo{Available: true, BiometryType: biolib.BiometryTouchID, Enrolled: true},
	})
	info, err := adapter.GetInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsPlatformDevice {
		t.Error("expected IsPlatformDevice=true")
	}
	if !info.SupportsUserVerification {
		t.Error("expected SupportsUserVerification=true")
	}
}

func TestAdapterMakeCredential(t *testing.T) {
	adapter := bioadapter.New(&mockAuth{
		info: biolib.BiometryInfo{Available: true, Enrolled: true},
	})
	params := client.RegistrationParams{
		RPID:             "example.com",
		RPName:           "Example",
		User:             types.PublicKeyCredentialUserEntity{ID: []byte("user1"), Name: "user", DisplayName: "User"},
		Challenge:        []byte("test-challenge"),
		Origin:           "https://example.com",
		ClientDataJSON:   []byte(`{"type":"webauthn.create"}`),
		ClientDataHash:   sha256sum([]byte(`{"type":"webauthn.create"}`)),
		PubKeyCredParams: []types.PublicKeyCredentialParameters{{Type: types.PublicKeyCredentialTypePublicKey, Alg: types.COSEAlgES256}},
		UserPresence:     true,
		UserVerification: false,
	}
	result, err := adapter.MakeCredential(context.Background(), params)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.CredentialID) == 0 {
		t.Error("expected non-empty CredentialID")
	}
	if len(result.ClientDataJSON) == 0 {
		t.Error("expected non-empty ClientDataJSON from bio")
	}
}

func TestAdapterGetAssertion(t *testing.T) {
	adapter := bioadapter.New(&mockAuth{
		info: biolib.BiometryInfo{Available: true, Enrolled: true},
	})
	params := client.AuthenticationParams{
		RPID:           "example.com",
		Challenge:      []byte("auth-challenge"),
		Origin:         "https://example.com",
		ClientDataJSON: []byte(`{"type":"webauthn.get"}`),
		ClientDataHash: sha256sum([]byte(`{"type":"webauthn.get"}`)),
		AllowList: []types.PublicKeyCredentialDescriptor{{
			Type: types.PublicKeyCredentialTypePublicKey,
			ID:   []byte("test-credential-id"),
		}},
		UserPresence:     true,
		UserVerification: false,
	}
	result, err := adapter.GetAssertion(context.Background(), params)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.CredentialID) == 0 {
		t.Error("expected non-empty CredentialID")
	}
	if len(result.Signature) == 0 {
		t.Error("expected non-empty Signature")
	}
	if len(result.ClientDataJSON) == 0 {
		t.Error("expected non-empty ClientDataJSON from bio")
	}
}

func TestAdapterTransports(t *testing.T) {
	adapter := bioadapter.New(&mockAuth{})
	transports := adapter.Transports()
	if len(transports) != 1 || transports[0] != types.AuthenticatorTransportInternal {
		t.Errorf("unexpected transports: %v", transports)
	}
}

func TestAdapterErrorMapping(t *testing.T) {
	adapter := bioadapter.New(&mockAuth{makeErr: biolib.ErrCredentialExcluded})
	_, err := adapter.MakeCredential(context.Background(), client.RegistrationParams{
		RPID: "example.com", Challenge: []byte("c"),
		PubKeyCredParams: []types.PublicKeyCredentialParameters{{Type: types.PublicKeyCredentialTypePublicKey, Alg: types.COSEAlgES256}},
	})
	if err == nil {
		t.Fatal("expected error")
	}
}

func sha256sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
