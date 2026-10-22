package negative_1

import "errors"

type AdminSession struct {
	Valid   bool
	IsAdmin bool
}

func ResetAllPasswords(session *AdminSession) error {
	if session == nil || !session.Valid || !session.IsAdmin {
		return errors.New("authenticated admin session required")
	}
	userStoreResetAllPasswordsToDefault()
	return nil
}

func userStoreResetAllPasswordsToDefault() {}
