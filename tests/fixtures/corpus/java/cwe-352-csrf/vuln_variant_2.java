public class vuln_variant_2 {
    public void transferFunds(String sessionUser, String toAccount, double amount) {
        handleTransfer(sessionUser, toAccount, amount);
    }

    private void handleTransfer(String sessionUser, String toAccount, double amount) {
        // GOLD: CWE-352
        Ledger.transfer(sessionUser, toAccount, amount);
    }

    static class Ledger {
        static void transfer(String from, String to, double amount) { }
    }
}
