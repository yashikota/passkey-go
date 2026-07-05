package client

import (
	"encoding/json"

	"github.com/yashikota/passkey-go/types"
)

type ClientData interface {
	Create(operation string, challenge types.Bytes, origin string) ([]byte, error)
	Hash() []byte
}

type DefaultClientData struct{}

func (DefaultClientData) Create(operation string, challenge types.Bytes, origin string) ([]byte, error) {
	return json.Marshal(types.ClientData{
		Type:      operation,
		Challenge: challenge,
		Origin:    origin,
	})
}

func (DefaultClientData) Hash() []byte { return nil }

type DefaultClientDataWithExtra struct {
	Extra map[string]any
}

func (d DefaultClientDataWithExtra) Create(operation string, challenge types.Bytes, origin string) ([]byte, error) {
	m := map[string]any{
		"type":      operation,
		"challenge": challenge,
		"origin":    origin,
	}
	for k, v := range d.Extra {
		m[k] = v
	}
	return json.Marshal(m)
}

func (DefaultClientDataWithExtra) Hash() []byte { return nil }

type DefaultClientDataWithCustomHash struct {
	ClientDataHash []byte
}

func (DefaultClientDataWithCustomHash) Create(operation string, challenge types.Bytes, origin string) ([]byte, error) {
	return DefaultClientData{}.Create(operation, challenge, origin)
}

func (d DefaultClientDataWithCustomHash) Hash() []byte {
	if d.ClientDataHash == nil {
		return nil
	}
	out := make([]byte, len(d.ClientDataHash))
	copy(out, d.ClientDataHash)
	return out
}
