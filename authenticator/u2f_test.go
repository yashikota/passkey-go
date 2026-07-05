package authenticator

import (
	"context"
	"encoding/binary"
	"testing"

	"github.com/yashikota/passkey-go/types"
)

func TestU2FRegisterThenAuthenticate(t *testing.T) {
	auth := New(types.EmptyAAGUID(), NewMemoryStore(), StaticUserValidation{})
	var req types.U2FRegisterRequest
	for i := 0; i < 32; i++ {
		req.Challenge[i] = byte(i)
		req.Application[i] = byte(32 - i)
	}
	handle := []byte("u2f-handle")
	registered, err := auth.RegisterU2F(context.Background(), req, handle)
	if err != nil {
		t.Fatal(err)
	}
	if len(registered.Bytes()) == 0 || len(registered.Signature) == 0 {
		t.Fatalf("incomplete u2f registration: %#v", registered)
	}
	authReq := types.U2FAuthenticationRequest{
		Parameter:   types.U2FEnforceUserPresence,
		Challenge:   req.Challenge,
		Application: req.Application,
		KeyHandle:   handle,
	}
	assertion, err := auth.AuthenticateU2F(context.Background(), authReq, 1, types.FlagUserPresent)
	if err != nil {
		t.Fatal(err)
	}
	if len(assertion.Signature) == 0 {
		t.Fatal("missing u2f signature")
	}
}

func TestHandleU2FVersionRequest(t *testing.T) {
	auth := New(types.EmptyAAGUID(), NewMemoryStore(), StaticUserValidation{})
	raw := make([]byte, 7)
	raw[1] = byte(types.U2FCommandVersion)
	binary.BigEndian.PutUint32(raw[3:7], 0)
	resp, err := auth.HandleU2FRequest(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp[:6]) != "U2F_V2" {
		t.Fatalf("unexpected version response: %x", resp)
	}
}
