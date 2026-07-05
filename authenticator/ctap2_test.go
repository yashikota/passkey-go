package authenticator

import (
	"context"
	"testing"

	"github.com/yashikota/passkey-go/types"
)

func TestHandleCTAP2GetInfo(t *testing.T) {
	auth := New(types.EmptyAAGUID(), NewMemoryStore(), StaticUserValidation{}, WithHmacSecret(NewHmacSecretWithoutUV()))
	payload, err := auth.HandleCTAP2CBOR(context.Background(), CTAP2CommandGetInfo, nil)
	if err != nil {
		t.Fatal(err)
	}
	info, err := types.ParseGetInfoResponseCBOR(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Versions) == 0 || !info.Options.UserPresence || len(info.Extensions) == 0 {
		t.Fatalf("unexpected getInfo response: %#v", info)
	}
}

func TestHandleCTAP2MakeCredentialThenGetAssertion(t *testing.T) {
	ctx := context.Background()
	auth := New(types.EmptyAAGUID(), NewMemoryStore(), StaticUserValidation{})
	rpID := "example.com"
	makeReq := types.MakeCredentialRequest{
		ClientDataHash: bytes32(3),
		RP:             types.PublicKeyCredentialRpEntity{ID: &rpID, Name: "Example"},
		User:           types.PublicKeyCredentialUserEntity{ID: []byte("user"), Name: "user", DisplayName: "User"},
		PubKeyCredParams: []types.PublicKeyCredentialParameters{{
			Type: types.PublicKeyCredentialTypePublicKey,
			Alg:  types.COSEAlgES256,
		}},
		Options: types.MakeCredentialOptions{UserPresence: true},
	}
	makePayload, err := makeReq.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	makeRespPayload, err := auth.HandleCTAP2CBOR(ctx, CTAP2CommandMakeCredential, makePayload)
	if err != nil {
		t.Fatal(err)
	}
	makeResp, err := types.ParseMakeCredentialResponseCBOR(makeRespPayload)
	if err != nil {
		t.Fatal(err)
	}
	assertReq := types.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: bytes32(4),
		AllowList: []types.PublicKeyCredentialDescriptor{{
			Type: types.PublicKeyCredentialTypePublicKey,
			ID:   makeResp.CredentialID,
		}},
		Options: types.GetAssertionOptions{UserPresence: true},
	}
	assertPayload, err := assertReq.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	assertRespPayload, err := auth.HandleCTAP2CBOR(ctx, CTAP2CommandGetAssertion, assertPayload)
	if err != nil {
		t.Fatal(err)
	}
	assertResp, err := types.ParseGetAssertionResponseCBOR(assertRespPayload)
	if err != nil {
		t.Fatal(err)
	}
	if len(assertResp.Signature) == 0 {
		t.Fatal("missing assertion signature")
	}
}
