package vuln_variant_2

func TransferFunds(sessionUser, toAccount string, amount float64) {
	handleTransfer(sessionUser, toAccount, amount)
}

func handleTransfer(sessionUser, toAccount string, amount float64) {
	// GOLD: CWE-352
	ledgerTransfer(sessionUser, toAccount, amount)
}

func ledgerTransfer(from, to string, amount float64) {}
