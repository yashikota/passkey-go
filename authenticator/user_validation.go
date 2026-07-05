package authenticator

import "context"

type UserValidationHint struct {
	RPID        string
	UserName    string
	UserDisplay string
	Operation   string
}

type UserCheck struct {
	UserPresent  bool
	UserVerified bool
}

type UserValidationMethod interface {
	CheckUser(context.Context, UserValidationHint) (UserCheck, error)
}

type StaticUserValidation struct {
	Check UserCheck
}

func (s StaticUserValidation) CheckUser(context.Context, UserValidationHint) (UserCheck, error) {
	if !s.Check.UserPresent && !s.Check.UserVerified {
		return UserCheck{UserPresent: true, UserVerified: true}, nil
	}
	return s.Check, nil
}
