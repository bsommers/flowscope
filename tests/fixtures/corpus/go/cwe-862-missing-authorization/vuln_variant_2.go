package vuln_variant_2

func DeleteAccount(requestingUser, targetAccountID string) {
	performDelete(targetAccountID)
}

func performDelete(targetAccountID string) {
	// GOLD: CWE-862
	accountStoreDelete(targetAccountID)
}

func accountStoreDelete(accountID string) {}
