package negative_1

import "errors"

func DeleteAccount(requestingUser string, requestingUserIsAdmin bool, targetAccountID string) error {
	if !requestingUserIsAdmin {
		return errors.New("requesting user lacks admin role")
	}
	accountStoreDelete(targetAccountID)
	return nil
}

func accountStoreDelete(accountID string) {}
