package authenticator

import (
	"context"
	"testing"

	"github.com/yashikota/passkey-go/types"
)

func TestGetNextAssertionReturnsPendingCredentials(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	auth := New(types.EmptyAAGUID(), store, StaticUserValidation{})
	rpID := "example.com"
	first := createCredentialForRP(t, ctx, auth, rpID, "user-1")
	second := createCredentialForRP(t, ctx, auth, rpID, "user-2")
	resp, err := auth.GetAssertion(ctx, types.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: bytes32(8),
		Options:        types.GetAssertionOptions{UserPresence: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.NumberOfCredentials == nil || *resp.NumberOfCredentials != 2 {
		t.Fatalf("expected two credentials, got %#v", resp.NumberOfCredentials)
	}
	next, err := auth.GetNextAssertion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if next.NumberOfCredentials != nil {
		t.Fatalf("getNextAssertion must omit numberOfCredentials, got %#v", next.NumberOfCredentials)
	}
	got := map[string]bool{string(resp.Credential.ID): true, string(next.Credential.ID): true}
	if !got[string(first)] || !got[string(second)] {
		t.Fatalf("unexpected credentials: %#v want %q and %q", got, first, second)
	}
	if _, err := auth.GetNextAssertion(ctx); err == nil {
		t.Fatal("expected no pending assertions after final credential")
	}
}

func TestHandleCTAP2GetNextAssertion(t *testing.T) {
	ctx := context.Background()
	auth := New(types.EmptyAAGUID(), NewMemoryStore(), StaticUserValidation{})
	rpID := "example.com"
	createCredentialForRP(t, ctx, auth, rpID, "user-1")
	createCredentialForRP(t, ctx, auth, rpID, "user-2")
	req := types.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: bytes32(9),
		Options:        types.GetAssertionOptions{UserPresence: true},
	}
	payload, err := req.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.HandleCTAP2CBOR(ctx, CTAP2CommandGetAssertion, payload); err != nil {
		t.Fatal(err)
	}
	nextPayload, err := auth.HandleCTAP2CBOR(ctx, CTAP2CommandGetNextAssertion, nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := types.ParseGetAssertionResponseCBOR(nextPayload)
	if err != nil {
		t.Fatal(err)
	}
	if next.Credential == nil || len(next.Signature) == 0 {
		t.Fatalf("incomplete getNext response: %#v", next)
	}
}

func createCredentialForRP(t *testing.T, ctx context.Context, auth *Authenticator, rpID, user string) types.Bytes {
	t.Helper()
	resp, err := auth.MakeCredential(ctx, types.MakeCredentialRequest{
		ClientDataHash: bytes32(7),
		RP:             types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
		User:           types.PublicKeyCredentialUserEntity{ID: []byte(user), Name: user, DisplayName: user},
		PubKeyCredParams: []types.PublicKeyCredentialParameters{{
			Type: types.PublicKeyCredentialTypePublicKey,
			Alg:  types.COSEAlgES256,
		}},
		Options: types.MakeCredentialOptions{ResidentKey: true, UserPresence: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp.CredentialID
}
