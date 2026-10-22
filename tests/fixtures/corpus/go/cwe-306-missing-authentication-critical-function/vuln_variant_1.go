package vuln_variant_1

func ResetAllPasswords() {
	// GOLD: CWE-306
	userStoreResetAllPasswordsToDefault()
}

func userStoreResetAllPasswordsToDefault() {}
