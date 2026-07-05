# passkey-go

`passkey-go` is a Go port-in-progress of
[`1Password/passkey-rs`](https://github.com/1Password/passkey-rs).

The target architecture mirrors the Rust project:

```text
Relying Party <-> client.Client <-> authenticator.Authenticator <-> CredentialStore
```

The public API is intentionally Go-shaped. Rust async methods become methods
that accept `context.Context`, Rust traits become Go interfaces, and errors are
ordinary Go errors with typed values for WebAuthn and CTAP2 cases.

## Status

This repository is being developed toward full passkey-rs crate parity. It
currently implements the software authenticator registration/authentication
foundation plus initial U2F, hmac-secret/PRF, and CTAP HID support.

| Area | Status | Notes |
| --- | --- | --- |
| `types` | Partial | Core WebAuthn and CTAP2 structs exist. JSON byte fields use base64url without padding. U2F, hmac-secret/PRF, WebAuthn extension, expanded getInfo capability fields, CTAP2 status code, authenticator-data parse/serialize, CTAP2 makeCredential/getAssertion/getInfo CBOR codecs, and makeCredential/getAssertion PIN/UV auth fields exist. Remaining parity work is mostly CTAP commands that passkey-rs itself does not fully implement and fixture parity. |
| `client` | Partial | `Register` and `Authenticate` are implemented for web and Android origins. RP ID validation, related origins, Android asset-links network validation, timeout handling, custom TLD providers, custom client data hashes, client data extras, PRF/credProps mapping, and WebAuthn response wrapping exist. Mediation behavior is not complete. |
| `authenticator` | Partial | Software authenticator supports ES256 credential creation and assertion signing with a pluggable credential store and user validation interface. CTAP2 CBOR command dispatch, get-next-assertion state, U2F APDU dispatch, U2F register/authenticate, hmac-secret credential storage, PRF outputs, and PIN/UV auth-param verification for makeCredential/getAssertion are present. Full clientPIN subcommand handling is not complete. |
| `publicsuffix` | Partial | Uses `golang.org/x/net/publicsuffix` for effective domain checks and supports custom provider injection through `client.WithTLDProvider`. |
| `transports` | Partial | CTAP transport interfaces, CTAP HID command/error/capability constants, broadcast CID, command parsing/encoding, and HID message packetization/reassembly exist. Real hardware I/O is not implemented. |
| `typeshare` | Generated | `internal/typeshare-overlay` contains the Go generation configuration, and `internal/generated/types/types.go` is generated from upstream `passkey-types` and `passkey-client`. Generated types are implementation input; reviewed shapes are promoted into the public API. |

## Install

```sh
go get github.com/yashikota/passkey-go
```

## Example

```go
package main

import (
	"context"
	"fmt"
	"net/url"

	"github.com/yashikota/passkey-go/authenticator"
	"github.com/yashikota/passkey-go/client"
	"github.com/yashikota/passkey-go/types"
)

func main() {
	ctx := context.Background()
	rpID := "example.com"
	origin, _ := url.Parse("https://login.example.com")

	auth := authenticator.New(
		types.EmptyAAGUID(),
		authenticator.NewMemoryStore(),
		authenticator.StaticUserValidation{},
	)
	c := client.New(auth)

	created, err := c.Register(ctx, origin, types.CredentialCreationOptions{
		PublicKey: types.PublicKeyCredentialCreationOptions{
			RP: types.PublicKeyCredentialRpEntity{
				ID:   &rpID,
				Name: "Example",
			},
			User: types.PublicKeyCredentialUserEntity{
				ID:          []byte("user-1"),
				Name:        "user@example.com",
				DisplayName: "Example User",
			},
			Challenge: []byte("registration challenge"),
			PubKeyCredParams: []types.PublicKeyCredentialParameters{{
				Type: types.PublicKeyCredentialTypePublicKey,
				Alg:  types.COSEAlgES256,
			}},
			Attestation: types.AttestationNone,
		},
	}, client.DefaultClientData{})
	if err != nil {
		panic(err)
	}

	assertion, err := c.Authenticate(ctx, origin, types.CredentialRequestOptions{
		PublicKey: types.PublicKeyCredentialRequestOptions{
			Challenge: []byte("authentication challenge"),
			RPID:      &rpID,
			AllowCredentials: []types.PublicKeyCredentialDescriptor{{
				Type: types.PublicKeyCredentialTypePublicKey,
				ID:   created.RawID,
			}},
			UserVerification: types.UserVerificationPreferred,
		},
	}, nil)
	if err != nil {
		panic(err)
	}

	fmt.Println(assertion.ID)
}
```

## Package Map

| passkey-rs crate | Go package | Current mapping |
| --- | --- | --- |
| `passkey` | root `passkey` | Convenience entry points only. |
| `passkey-client` | `client` | `Client.Register`, `Client.Authenticate`, client data generation, RP ID checks. |
| `passkey-authenticator` | `authenticator` | Software authenticator, memory store, user validation, ES256 make credential/get assertion. |
| `passkey-types` | `types` | Selected WebAuthn/CTAP2 structs and helpers. |
| `passkey-transports` | `transports` | Interface skeleton only. |
| `public-suffix` | `publicsuffix` | Effective-domain checks using Go's public suffix package. |

## Porting Check

I checked this code against the current `passkey-rs` layout and public behavior
surface. The implementation is internally consistent and the implemented happy
path works, but it is not a complete port yet.

Implemented and checked:

- Package split matches the five passkey-rs sub-libraries plus a root package.
- `client.Client` exposes Go equivalents of `register()` and `authenticate()`.
- `authenticator.Authenticator` exposes Go equivalents of `make_credential()`,
  `get_assertion()`, and `get_info()`.
- ES256 is the only supported algorithm, matching the current upstream
  limitation.
- Default authenticator transports are `internal` and `hybrid`, matching
  passkey-rs.
- Credential ID length is clamped to 16..64 bytes, matching passkey-rs behavior.
- Registration stores a generated P-256 credential and returns WebAuthn
  `CreatedPublicKeyCredential`.
- Discoverable credential creation follows store discoverability support:
  resident-key requests fail when unsupported, forced-discoverable stores always
  create discoverable credentials, and same RP/user discoverable credentials are
  replaced.
- Non-discoverable credentials are not returned for allowList-free discovery
  assertions.
- Authentication finds a credential, builds authenticator data, and signs
  `authenticatorData || clientDataHash`.
- JSON `Bytes` fields encode as base64url without padding.
- RP ID validation rejects unrelated domains and requires HTTPS except for the
  explicit localhost development option.
- Resident-key `preferred` follows authenticator getInfo capability rather than
  forcing discoverable credentials on unsupported stores.
- U2F request/response parsing and authenticator U2F register/authenticate paths
  are implemented.
- hmac-secret/PRF data structures and hmac-secret credential material storage
  are implemented.
- PRF registration/authentication outputs are mapped back to WebAuthn extension
  outputs.
- Related origins validation and custom TLD providers are implemented.
- Android asset-links network validation and Android-origin registration/authentication are implemented.
- CTAP2 authenticator data can be serialized and parsed.
- CTAP2 makeCredential, getAssertion, and getInfo request/response CBOR codecs
  are implemented and wired into the software authenticator dispatcher.
- CTAP2 getInfo includes the optional capability fields from passkey-rs such as
  max message size, PIN protocols, algorithms, PIN policy fields, attestation
  formats, reset transports, and discoverable-credential counters.
- CTAP2 makeCredential/getAssertion `pinAuth` and `pinProtocol` fields are
  encoded/decoded and verified as the first 16 bytes of HMAC-SHA-256 over
  `clientDataHash` with the configured PIN/UV auth token.
- CTAP2 makeCredential response optional `epAtt` and `largeBlobKey` fields are
  encoded/decoded, and `hmac-secret-mc` uses the upstream `HmacGetSecretInput`
  shape.
- A valid PIN/UV auth parameter satisfies user verification and sets the UV flag
  in authenticator data.
- CTAP2 get-next-assertion state handling is implemented and wired into the
  command dispatcher.
- CTAP HID message packetization and continuation-packet reassembly are
  implemented.
- CTAP HID command/error parsing, encoded command bytes, broadcast CID, keepalive
  statuses, and capability constants are implemented.

Known gaps:

- CBOR support covers CTAP2 makeCredential, getAssertion, getInfo, COSE public
  keys, authenticator data, PIN/UV auth fields, and WebAuthn attestation
  objects.
- COSE private keys are stored as SEC1 DER in `types.Passkey.PrivateKey`, not as
  the same COSE key structure used internally by passkey-rs.
- No passkey-rs fixture parity tests yet.
- No WebAuthn server-side verification; this library models the client and
  authenticator side just like passkey-rs.
- No CTAP2 clientPIN subcommand implementation or real CTAP HID device I/O.
  passkey-rs currently exposes `pin_auth` request fields but does not implement
  a full authenticatorClientPIN command path either.
- `typeshare` generates upstream WebAuthn/client shapes into
  `internal/generated/types`; generated shapes still need ongoing reconciliation
  when upstream adds new annotations.
- `MemoryStore` is for tests and demos. Production code should provide its own
  `CredentialStore`.

## Development

Run the full local check:

```sh
go test ./...
go vet ./...
```

Current expected result:

```text
go test ./...  # 30 tests pass across 7 packages
go vet ./...   # passes
```

## typeshare Workflow

The Rust-to-Go type sync lives under `internal/typeshare-overlay`.
`typeshare` should be used to generate implementation input, not as the sole
source of the public API.

Expected command shape:

```sh
cargo install typeshare-cli --features go
typeshare ./passkey-rs/passkey-types ./passkey-rs/passkey-client \
  --lang go \
  --go-package generated \
  --config-file internal/typeshare-overlay/typeshare.toml \
  --output-file internal/generated/types/types.go
```

Generated files stay under `internal/generated`. Promote only reviewed, tested
shapes into public packages.

## License

This project is intended to preserve the upstream licensing model:
MIT OR Apache-2.0.

Upstream project: `1Password/passkey-rs`.
