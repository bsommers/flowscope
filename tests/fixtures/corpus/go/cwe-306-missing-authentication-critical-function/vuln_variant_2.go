package vuln_variant_2

func ResetAllPasswords() {
	performReset()
}

func performReset() {
	// GOLD: CWE-306
	userStoreResetAllPasswordsToDefault()
}

func userStoreResetAllPasswordsToDefault() {}
