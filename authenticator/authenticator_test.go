package authenticator

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/yashikota/passkey-go/types"
)

func TestMakeCredentialRejectsExcludedCredential(t *testing.T) {
	ctx := context.Background()
	rpID := "example.com"
	store := NewMemoryStore()
	auth := New(types.EmptyAAGUID(), store, StaticUserValidation{})
	req := types.MakeCredentialRequest{
		ClientDataHash: bytes32(1),
		RP:             types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
		User:           types.PublicKeyCredentialUserEntity{ID: []byte("u1"), Name: "u", DisplayName: "User"},
		PubKeyCredParams: []types.PublicKeyCredentialParameters{{
			Type: types.PublicKeyCredentialTypePublicKey,
			Alg:  types.COSEAlgES256,
		}},
		Options: types.MakeCredentialOptions{UserPresence: true, UserVerification: true},
	}
	created, err := auth.MakeCredential(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	req.ExcludeList = []types.PublicKeyCredentialDescriptor{{
		Type: types.PublicKeyCredentialTypePublicKey,
		ID:   created.CredentialID,
	}}
	if _, err := auth.MakeCredential(ctx, req); err == nil {
		t.Fatal("expected exclusion error")
	}
}

func TestMakeCredentialPINUVAuthSetsUserVerifiedFlag(t *testing.T) {
	ctx := context.Background()
	rpID := "example.com"
	token := bytes32(9)
	protocol := uint8(1)
	auth := New(
		types.EmptyAAGUID(),
		NewMemoryStore(),
		StaticUserValidation{Check: UserCheck{UserPresent: true}},
		WithPINUVAuthToken(token, protocol),
	)
	req := types.MakeCredentialRequest{
		ClientDataHash: bytes32(1),
		RP:             types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
		User:           types.PublicKeyCredentialUserEntity{ID: []byte("u1"), Name: "u", DisplayName: "User"},
		PubKeyCredParams: []types.PublicKeyCredentialParameters{{
			Type: types.PublicKeyCredentialTypePublicKey,
			Alg:  types.COSEAlgES256,
		}},
		Options:     types.MakeCredentialOptions{UserPresence: true, UserVerification: true},
		PinAuth:     pinAuthParameter(token, bytes32(1)),
		PinProtocol: &protocol,
	}
	resp, err := auth.MakeCredential(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	authData, err := types.ParseAuthenticatorData(resp.AuthenticatorData)
	if err != nil {
		t.Fatal(err)
	}
	if authData.Flags&types.FlagUserVerified == 0 {
		t.Fatalf("expected UV flag in authenticator data, got 0x%02x", byte(authData.Flags))
	}
}

func TestGetAssertionInvalidPINUVAuthFails(t *testing.T) {
	ctx := context.Background()
	rpID := "example.com"
	token := bytes32(7)
	protocol := uint8(1)
	auth := New(
		types.EmptyAAGUID(),
		NewMemoryStore(),
		StaticUserValidation{Check: UserCheck{UserPresent: true}},
		WithPINUVAuthToken(token, protocol),
	)
	created, err := auth.MakeCredential(ctx, types.MakeCredentialRequest{
		ClientDataHash: bytes32(2),
		RP:             types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
		User:           types.PublicKeyCredentialUserEntity{ID: []byte("u1"), Name: "u", DisplayName: "User"},
		PubKeyCredParams: []types.PublicKeyCredentialParameters{{
			Type: types.PublicKeyCredentialTypePublicKey,
			Alg:  types.COSEAlgES256,
		}},
		Options: types.MakeCredentialOptions{UserPresence: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = auth.GetAssertion(ctx, types.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: bytes32(3),
		AllowList: []types.PublicKeyCredentialDescriptor{{
			Type: types.PublicKeyCredentialTypePublicKey,
			ID:   created.CredentialID,
		}},
		Options:     types.GetAssertionOptions{UserPresence: true, UserVerification: true},
		PinAuth:     []byte("wrong-auth-param"),
		PinProtocol: &protocol,
	})
	var ctapErr *types.CTAP2Error
	if !errors.As(err, &ctapErr) || ctapErr.Code != types.CTAP2ErrPinAuthInvalid {
		t.Fatalf("expected pin auth invalid, got %v", err)
	}
}

func TestNonDiscoverableCredentialRequiresAllowList(t *testing.T) {
	ctx := context.Background()
	rpID := "example.com"
	auth := New(types.EmptyAAGUID(), NewMemoryStore(), StaticUserValidation{})
	created, err := auth.MakeCredential(ctx, types.MakeCredentialRequest{
		ClientDataHash: bytes32(4),
		RP:             types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
		User:           types.PublicKeyCredentialUserEntity{ID: []byte("u1"), Name: "u", DisplayName: "User"},
		PubKeyCredParams: []types.PublicKeyCredentialParameters{{
			Type: types.PublicKeyCredentialTypePublicKey,
			Alg:  types.COSEAlgES256,
		}},
		Options: types.MakeCredentialOptions{UserPresence: true, ResidentKey: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.GetAssertion(ctx, types.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: bytes32(5),
		Options:        types.GetAssertionOptions{UserPresence: true},
	}); err == nil {
		t.Fatal("expected no credentials without allowList")
	}
	if _, err := auth.GetAssertion(ctx, types.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: bytes32(6),
		AllowList: []types.PublicKeyCredentialDescriptor{{
			Type: types.PublicKeyCredentialTypePublicKey,
			ID:   created.CredentialID,
		}},
		Options: types.GetAssertionOptions{UserPresence: true},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverableCredentialOverwritesSameRPAndUser(t *testing.T) {
	ctx := context.Background()
	rpID := "example.com"
	store := NewMemoryStore()
	auth := New(types.EmptyAAGUID(), store, StaticUserValidation{})
	req := types.MakeCredentialRequest{
		ClientDataHash: bytes32(7),
		RP:             types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
		User:           types.PublicKeyCredentialUserEntity{ID: []byte("u1"), Name: "u", DisplayName: "User"},
		PubKeyCredParams: []types.PublicKeyCredentialParameters{{
			Type: types.PublicKeyCredentialTypePublicKey,
			Alg:  types.COSEAlgES256,
		}},
		Options: types.MakeCredentialOptions{UserPresence: true, ResidentKey: true},
	}
	first, err := auth.MakeCredential(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	req.ClientDataHash = bytes32(8)
	second, err := auth.MakeCredential(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if string(first.CredentialID) == string(second.CredentialID) {
		t.Fatal("expected a new credential id")
	}
	found, err := store.FindCredentials(ctx, rpID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || string(found[0].CredentialID) != string(second.CredentialID) {
		t.Fatalf("expected only replacement credential, got %#v", found)
	}
}

func bytes32(v byte) types.Bytes {
	out := make([]byte, 32)
	for i := range out {
		out[i] = v
	}
	return out
}

func pinAuthParameter(token, clientDataHash []byte) types.Bytes {
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(clientDataHash)
	return types.CloneBytes(mac.Sum(nil)[:16])
}
