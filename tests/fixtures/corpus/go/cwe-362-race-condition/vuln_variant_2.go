package vuln_variant_2

type Account2 struct {
	balance int
}

func (a *Account2) Withdraw(amount int) bool {
	return a.tryWithdraw(amount)
}

func (a *Account2) tryWithdraw(amount int) bool {
	// GOLD: CWE-362
	if a.balance >= amount {
		a.balance -= amount
		return true
	}
	return false
}
