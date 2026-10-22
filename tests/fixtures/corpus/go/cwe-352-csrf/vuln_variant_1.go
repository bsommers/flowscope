package vuln_variant_1

func TransferFunds(sessionUser, toAccount string, amount float64) {
	// GOLD: CWE-352
	ledgerTransfer(sessionUser, toAccount, amount)
}

func ledgerTransfer(from, to string, amount float64) {}
