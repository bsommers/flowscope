public class vuln_variant_2 {
    private int balance;

    public vuln_variant_2(int initialBalance) {
        this.balance = initialBalance;
    }

    public boolean withdraw(int amount) {
        return tryWithdraw(amount);
    }

    private boolean tryWithdraw(int amount) {
        // GOLD: CWE-362
        if (balance >= amount) {
            balance -= amount;
            return true;
        }
        return false;
    }
}
