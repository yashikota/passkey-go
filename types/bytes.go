package types

import (
	"encoding/base64"
	"encoding/json"
)

// Bytes encodes WebAuthn byte fields as base64url without padding in JSON.
type Bytes []byte

func (b Bytes) MarshalJSON() ([]byte, error) {
	return json.Marshal(base64.RawURLEncoding.EncodeToString(b))
}

func (b *Bytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	out, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	*b = out
	return nil
}

func CloneBytes(in []byte) Bytes {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return Bytes(out)
}
