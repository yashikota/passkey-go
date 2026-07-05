# typeshare overlay

This directory is the generation boundary for the Rust-to-Go type sync.

The upstream `1Password/passkey-rs` repository already has optional
`typeshare` features in `passkey-types` and `passkey-client`, but not every
public Rust type is annotated for Go output. Keep annotation patches or
generated overlay copies here instead of editing generated Go code by hand.

Expected generation command shape:

```sh
cargo install typeshare-cli --features go
typeshare ./passkey-rs/passkey-types ./passkey-rs/passkey-client \
  --lang go \
  --go-package generated \
  --config-file typeshare.toml \
  --output-file ../../internal/generated/types/types.go
```

Generated files under `internal/generated` are implementation inputs. Public
Go APIs live in `types`, `client`, `authenticator`, `publicsuffix`, and
`transports`.
