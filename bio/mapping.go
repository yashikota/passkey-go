package bio

import (
	biolib "github.com/yashikota/bio"
	"github.com/yashikota/passkey-go/types"
)

func mapCredParams(in []types.PublicKeyCredentialParameters) []biolib.CredentialParameter {
	out := make([]biolib.CredentialParameter, 0, len(in))
	for _, p := range in {
		out = append(out, biolib.CredentialParameter{
			Type:      string(p.Type),
			Algorithm: biolib.COSEAlgorithm(p.Alg),
		})
	}
	return out
}

func mapDescriptors(in []types.PublicKeyCredentialDescriptor) []biolib.CredentialDescriptor {
	if len(in) == 0 {
		return nil
	}
	out := make([]biolib.CredentialDescriptor, len(in))
	for i, d := range in {
		out[i] = biolib.CredentialDescriptor{
			Type: string(d.Type),
			ID:   d.ID,
		}
	}
	return out
}

func mapUV(uv bool) biolib.UserVerification {
	if uv {
		return biolib.UVRequired
	}
	return biolib.UVPreferred
}
