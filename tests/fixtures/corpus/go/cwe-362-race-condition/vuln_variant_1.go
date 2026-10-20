package vuln_variant_1

type Account struct {
	balance int
}

func (a *Account) Withdraw(amount int) bool {
	// GOLD: CWE-362
	if a.balance >= amount {
		a.balance -= amount
		return true
	}
	return false
}
