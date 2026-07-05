package authenticator

import (
	"crypto/rand"
	"io"

	"github.com/yashikota/passkey-go/types"
)

type HmacSecretCredentialSupport int

const (
	HmacSecretWithUVOnly HmacSecretCredentialSupport = iota
	HmacSecretWithAndWithoutUV
)

type HmacSecretConfig struct {
	CredentialSupport    HmacSecretCredentialSupport
	MakeCredentialOutput bool
}

func NewHmacSecretWithUVOnly() HmacSecretConfig {
	return HmacSecretConfig{CredentialSupport: HmacSecretWithUVOnly}
}

func NewHmacSecretWithoutUV() HmacSecretConfig {
	return HmacSecretConfig{CredentialSupport: HmacSecretWithAndWithoutUV}
}

func (c HmacSecretConfig) EnableOnMakeCredential() HmacSecretConfig {
	c.MakeCredentialOutput = true
	return c
}

func (c HmacSecretConfig) newStoredSecret(requested bool) (*types.StoredHmacSecret, error) {
	if !requested {
		return nil, nil
	}
	withUV, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	out := &types.StoredHmacSecret{CredWithUV: withUV}
	if c.CredentialSupport == HmacSecretWithAndWithoutUV {
		withoutUV, err := randomSecret32()
		if err != nil {
			return nil, err
		}
		out.CredWithoutUV = withoutUV
	}
	return out, nil
}

func randomSecret32() (types.Bytes, error) {
	out := make([]byte, 32)
	_, err := io.ReadFull(rand.Reader, out)
	return out, err
}
