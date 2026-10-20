public class vuln_variant_1 {
    // GOLD: CWE-862
    public void deleteAccount(String requestingUser, String targetAccountId) {
        AccountStore.delete(targetAccountId);
    }

    static class AccountStore {
        static void delete(String accountId) { }
    }
}
