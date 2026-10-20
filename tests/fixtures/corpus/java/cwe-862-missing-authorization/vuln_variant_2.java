public class vuln_variant_2 {
    public void deleteAccount(String requestingUser, String targetAccountId) {
        performDelete(targetAccountId);
    }

    private void performDelete(String targetAccountId) {
        // GOLD: CWE-862
        AccountStore.delete(targetAccountId);
    }

    static class AccountStore {
        static void delete(String accountId) { }
    }
}
