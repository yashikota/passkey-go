package passkey

import (
	"github.com/yashikota/passkey-go/authenticator"
	"github.com/yashikota/passkey-go/client"
	"github.com/yashikota/passkey-go/types"
)

func NewMemoryClient() *client.Client {
	auth := authenticator.New(types.EmptyAAGUID(), authenticator.NewMemoryStore(), authenticator.StaticUserValidation{})
	return client.New(client.NewCTAP2Backend(auth), client.AllowsInsecureLocalhost(true))
}
