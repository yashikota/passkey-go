package types

import "testing"

func TestAuthenticatorDataRoundTrip(t *testing.T) {
	_, _, publicKey, err := GenerateP256Key()
	if err != nil {
		t.Fatal(err)
	}
	authData := NewAuthenticatorData("example.com", FlagUserPresent|FlagAttestedCredentialData, 42)
	authData.AttestedCredentialData = &AttestedCredentialData{
		AAGUID:              EmptyAAGUID(),
		CredentialID:        []byte("credential-id"),
		CredentialPublicKey: publicKey,
	}
	parsed, err := ParseAuthenticatorData(authData.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.SignCount != 42 || parsed.AttestedCredentialData == nil {
		t.Fatalf("unexpected parsed data: %#v", parsed)
	}
	if string(parsed.AttestedCredentialData.CredentialID) != "credential-id" {
		t.Fatalf("credential id mismatch: %q", parsed.AttestedCredentialData.CredentialID)
	}
}
