public class vuln_variant_1 {
    // GOLD: CWE-352
    public void transferFunds(String sessionUser, String toAccount, double amount) {
        Ledger.transfer(sessionUser, toAccount, amount);
    }

    static class Ledger {
        static void transfer(String from, String to, double amount) { }
    }
}
