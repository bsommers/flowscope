public class vuln_variant_1 {
    private int balance;

    public vuln_variant_1(int initialBalance) {
        this.balance = initialBalance;
    }

    public boolean withdraw(int amount) {
        // GOLD: CWE-362
        if (balance >= amount) {
            balance -= amount;
            return true;
        }
        return false;
    }
}
