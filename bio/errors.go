package bio

import (
	"errors"

	biolib "github.com/yashikota/bio"
	"github.com/yashikota/passkey-go/types"
)

func mapError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, biolib.ErrUnsupportedPlatform):
		return types.NewWebAuthnError(types.WebAuthnErrorNotSupported, err.Error())
	case errors.Is(err, biolib.ErrNotAvailable):
		return types.NewWebAuthnError(types.WebAuthnErrorNotAllowed, err.Error())
	case errors.Is(err, biolib.ErrNotEnrolled):
		return types.NewWebAuthnError(types.WebAuthnErrorNotAllowed, err.Error())
	case errors.Is(err, biolib.ErrUserCanceled):
		return types.NewWebAuthnError(types.WebAuthnErrorNotAllowed, err.Error())
	case errors.Is(err, biolib.ErrTimeout):
		return types.NewWebAuthnError(types.WebAuthnErrorNotAllowed, err.Error())
	case errors.Is(err, biolib.ErrCredentialExcluded):
		return types.NewCTAP2Error(types.CTAP2ErrCredentialExcluded, err.Error())
	case errors.Is(err, biolib.ErrNoCredentials):
		return types.NewCTAP2Error(types.CTAP2ErrNoCredentials, err.Error())
	case errors.Is(err, biolib.ErrInvalidParameter):
		return types.NewCTAP2Error(types.CTAP2ErrInvalidParameter, err.Error())
	default:
		return types.NewWebAuthnError(types.WebAuthnErrorUnknown, err.Error())
	}
}
