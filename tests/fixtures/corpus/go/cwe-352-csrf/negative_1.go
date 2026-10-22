package negative_1

import "errors"

func TransferFunds(sessionUser, sessionCSRFToken, requestCSRFToken, toAccount string, amount float64) error {
	if sessionCSRFToken != requestCSRFToken {
		return errors.New("invalid CSRF token")
	}
	ledgerTransfer(sessionUser, toAccount, amount)
	return nil
}

func ledgerTransfer(from, to string, amount float64) {}
