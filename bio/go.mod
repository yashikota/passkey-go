module github.com/yashikota/passkey-go/bio

go 1.26.4

require (
	github.com/yashikota/bio v0.0.0
	github.com/yashikota/passkey-go v0.0.0
)

require (
	github.com/ebitengine/purego v0.10.1 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sys v0.46.0 // indirect
)

replace (
	github.com/yashikota/bio => ../../bio
	github.com/yashikota/passkey-go => ../
)
