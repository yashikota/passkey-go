package types

import "fmt"

type WebAuthnErrorCode string

const (
	WebAuthnErrorInvalidState     WebAuthnErrorCode = "InvalidStateError"
	WebAuthnErrorNotAllowed       WebAuthnErrorCode = "NotAllowedError"
	WebAuthnErrorNotSupported     WebAuthnErrorCode = "NotSupportedError"
	WebAuthnErrorSecurity         WebAuthnErrorCode = "SecurityError"
	WebAuthnErrorUnknown          WebAuthnErrorCode = "UnknownError"
	WebAuthnErrorConstraint       WebAuthnErrorCode = "ConstraintError"
	WebAuthnErrorUserConsent      WebAuthnErrorCode = "UserConsentError"
	WebAuthnErrorUserVerification WebAuthnErrorCode = "UserVerificationError"
)

type WebAuthnError struct {
	Code    WebAuthnErrorCode
	Message string
	Cause   error
}

func (e *WebAuthnError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message == "" {
		return string(e.Code)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *WebAuthnError) Unwrap() error { return e.Cause }

func NewWebAuthnError(code WebAuthnErrorCode, msg string) *WebAuthnError {
	return &WebAuthnError{Code: code, Message: msg}
}

type CTAP2StatusCode byte

const (
	CTAP1ErrSuccess                 CTAP2StatusCode = 0x00
	CTAP2ErrInvalidCommand          CTAP2StatusCode = 0x01
	CTAP2ErrInvalidParameter        CTAP2StatusCode = 0x02
	CTAP2ErrInvalidLength           CTAP2StatusCode = 0x03
	CTAP2ErrCborUnexpectedType      CTAP2StatusCode = 0x11
	CTAP2ErrInvalidCbor             CTAP2StatusCode = 0x12
	CTAP2ErrMissingParameter        CTAP2StatusCode = 0x14
	CTAP2ErrLimitExceeded           CTAP2StatusCode = 0x15
	CTAP2ErrFingerprintDatabaseFull CTAP2StatusCode = 0x17
	CTAP2ErrLargeBlobStorageFull    CTAP2StatusCode = 0x18
	CTAP2ErrCredentialExcluded      CTAP2StatusCode = 0x19
	CTAP2ErrProcessing              CTAP2StatusCode = 0x21
	CTAP2ErrInvalidCredential       CTAP2StatusCode = 0x22
	CTAP2ErrUserActionPending       CTAP2StatusCode = 0x23
	CTAP2ErrOperationPending        CTAP2StatusCode = 0x24
	CTAP2ErrNoOperations            CTAP2StatusCode = 0x25
	CTAP2ErrUnsupportedAlg          CTAP2StatusCode = 0x26
	CTAP2ErrOperationDenied         CTAP2StatusCode = 0x27
	CTAP2ErrKeyStoreFull            CTAP2StatusCode = 0x28
	CTAP2ErrUnsupportedOption       CTAP2StatusCode = 0x2b
	CTAP2ErrInvalidOption           CTAP2StatusCode = 0x2c
	CTAP2ErrKeepAliveCancel         CTAP2StatusCode = 0x2d
	CTAP2ErrNoCredentials           CTAP2StatusCode = 0x2e
	CTAP2ErrUserActionTimeout       CTAP2StatusCode = 0x2f
	CTAP2ErrNotAllowed              CTAP2StatusCode = 0x30
	CTAP2ErrPinInvalid              CTAP2StatusCode = 0x31
	CTAP2ErrPinBlocked              CTAP2StatusCode = 0x32
	CTAP2ErrPinAuthInvalid          CTAP2StatusCode = 0x33
	CTAP2ErrPinAuthBlocked          CTAP2StatusCode = 0x34
	CTAP2ErrPinNotSet               CTAP2StatusCode = 0x35
	CTAP2ErrPUATRequired            CTAP2StatusCode = 0x36
	CTAP2ErrPinPolicyViolation      CTAP2StatusCode = 0x37
	CTAP2ErrRequestTooLarge         CTAP2StatusCode = 0x39
	CTAP2ErrActionTimeout           CTAP2StatusCode = 0x3a
	CTAP2ErrUserPresenceRequired    CTAP2StatusCode = 0x3b
	CTAP2ErrUserVerificationBlocked CTAP2StatusCode = 0x3c
	CTAP2ErrIntegrityFailure        CTAP2StatusCode = 0x3d
	CTAP2ErrInvalidSubcommand       CTAP2StatusCode = 0x3e
	CTAP2ErrUserVerificationInvalid CTAP2StatusCode = 0x3f
	CTAP2ErrUnauthorizedPermission  CTAP2StatusCode = 0x40
	CTAP2ErrOther                   CTAP2StatusCode = 0x7f
)

type CTAP2Error struct {
	Code    CTAP2StatusCode
	Message string
}

func (e *CTAP2Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message == "" {
		return fmt.Sprintf("ctap2 status 0x%02x", byte(e.Code))
	}
	return fmt.Sprintf("ctap2 status 0x%02x: %s", byte(e.Code), e.Message)
}

func NewCTAP2Error(code CTAP2StatusCode, msg string) *CTAP2Error {
	return &CTAP2Error{Code: code, Message: msg}
}

func (c CTAP2StatusCode) IsKnownCTAP2() bool {
	switch c {
	case CTAP1ErrSuccess,
		CTAP2ErrCborUnexpectedType,
		CTAP2ErrInvalidCbor,
		CTAP2ErrMissingParameter,
		CTAP2ErrLimitExceeded,
		CTAP2ErrFingerprintDatabaseFull,
		CTAP2ErrLargeBlobStorageFull,
		CTAP2ErrCredentialExcluded,
		CTAP2ErrProcessing,
		CTAP2ErrInvalidCredential,
		CTAP2ErrUserActionPending,
		CTAP2ErrOperationPending,
		CTAP2ErrNoOperations,
		CTAP2ErrUnsupportedAlg,
		CTAP2ErrOperationDenied,
		CTAP2ErrKeyStoreFull,
		CTAP2ErrUnsupportedOption,
		CTAP2ErrInvalidOption,
		CTAP2ErrKeepAliveCancel,
		CTAP2ErrNoCredentials,
		CTAP2ErrUserActionTimeout,
		CTAP2ErrNotAllowed,
		CTAP2ErrPinInvalid,
		CTAP2ErrPinBlocked,
		CTAP2ErrPinAuthInvalid,
		CTAP2ErrPinAuthBlocked,
		CTAP2ErrPinNotSet,
		CTAP2ErrPUATRequired,
		CTAP2ErrPinPolicyViolation,
		CTAP2ErrRequestTooLarge,
		CTAP2ErrActionTimeout,
		CTAP2ErrUserPresenceRequired,
		CTAP2ErrUserVerificationBlocked,
		CTAP2ErrIntegrityFailure,
		CTAP2ErrInvalidSubcommand,
		CTAP2ErrUserVerificationInvalid,
		CTAP2ErrUnauthorizedPermission:
		return true
	default:
		return false
	}
}

func (c CTAP2StatusCode) IsExtensionError() bool {
	return c >= 0xe0 && c <= 0xef
}

func (c CTAP2StatusCode) IsVendorError() bool {
	return c >= 0xf0
}
