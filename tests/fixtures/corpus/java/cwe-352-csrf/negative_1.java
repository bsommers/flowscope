public class negative_1 {
    public void transferFunds(String sessionUser, String sessionCsrfToken, String requestCsrfToken,
            String toAccount, double amount) {
        if (!sessionCsrfToken.equals(requestCsrfToken)) {
            throw new SecurityException("invalid CSRF token");
        }
        Ledger.transfer(sessionUser, toAccount, amount);
    }

    static class Ledger {
        static void transfer(String from, String to, double amount) { }
    }
}
