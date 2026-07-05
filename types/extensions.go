package types

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

type HmacGetSecretInput struct {
	KeyAgreement      any    `json:"keyAgreement,omitempty"`
	SaltEnc           Bytes  `json:"saltEnc"`
	SaltAuth          Bytes  `json:"saltAuth"`
	PinUVAuthProtocol *uint8 `json:"pinUvAuthProtocol,omitempty"`
}

type HmacSecretSaltOrOutput struct {
	data      [64]byte
	hasSecond bool
}

func NewHmacSecretSaltOrOutput(first [32]byte, second *[32]byte) HmacSecretSaltOrOutput {
	var out HmacSecretSaltOrOutput
	copy(out.data[:32], first[:])
	if second != nil {
		copy(out.data[32:], second[:])
		out.hasSecond = true
	}
	return out
}

func HmacSecretSaltOrOutputFromBytes(data []byte) (HmacSecretSaltOrOutput, error) {
	var out HmacSecretSaltOrOutput
	switch len(data) {
	case 32:
		copy(out.data[:32], data)
	case 64:
		copy(out.data[:], data)
		out.hasSecond = true
	default:
		return out, errors.New("hmac-secret salt/output must be 32 or 64 bytes")
	}
	return out, nil
}

func (h HmacSecretSaltOrOutput) Bytes() Bytes {
	if h.hasSecond {
		return CloneBytes(h.data[:])
	}
	return CloneBytes(h.data[:32])
}

func (h HmacSecretSaltOrOutput) First() []byte { return h.data[:32] }

func (h HmacSecretSaltOrOutput) Second() []byte {
	if !h.hasSecond {
		return nil
	}
	return h.data[32:]
}

type AuthenticatorPRFInputs struct {
	Eval             *AuthenticatorPRFValues           `json:"eval,omitempty"`
	EvalByCredential map[string]AuthenticatorPRFValues `json:"evalByCredential,omitempty"`
}

type AuthenticatorPRFValues struct {
	First  [32]byte  `json:"first"`
	Second *[32]byte `json:"second,omitempty"`
}

type AuthenticatorPRFMakeOutputs struct {
	Enabled bool                    `json:"enabled"`
	Results *AuthenticatorPRFValues `json:"results,omitempty"`
}

type AuthenticatorPRFGetOutputs struct {
	Results AuthenticatorPRFValues `json:"results"`
}

type CredentialExtensions struct {
	HmacSecret *StoredHmacSecret `json:"hmacSecret,omitempty"`
}

type StoredHmacSecret struct {
	CredWithUV    Bytes `json:"credWithUv,omitempty"`
	CredWithoutUV Bytes `json:"credWithoutUv,omitempty"`
}

func CalculateHmacSecret(stored StoredHmacSecret, values AuthenticatorPRFValues, uv bool) (AuthenticatorPRFValues, bool) {
	key := stored.CredWithoutUV
	if uv && len(stored.CredWithUV) > 0 {
		key = stored.CredWithUV
	}
	if len(key) == 0 {
		return AuthenticatorPRFValues{}, false
	}
	first := hmacSHA256Array(key, values.First[:])
	var second *[32]byte
	if values.Second != nil {
		v := hmacSHA256Array(key, values.Second[:])
		second = &v
	}
	return AuthenticatorPRFValues{First: first, Second: second}, true
}

func hmacSHA256Array(key, data []byte) [32]byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
