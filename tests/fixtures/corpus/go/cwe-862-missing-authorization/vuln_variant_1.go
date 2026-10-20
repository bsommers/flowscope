package vuln_variant_1

func DeleteAccount(requestingUser, targetAccountID string) {
	// GOLD: CWE-862
	accountStoreDelete(targetAccountID)
}

func accountStoreDelete(accountID string) {}
