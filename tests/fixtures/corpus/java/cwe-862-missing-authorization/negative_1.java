public class negative_1 {
    public void deleteAccount(String requestingUser, boolean requestingUserIsAdmin, String targetAccountId) {
        if (!requestingUserIsAdmin) {
            throw new SecurityException("requesting user lacks admin role");
        }
        AccountStore.delete(targetAccountId);
    }

    static class AccountStore {
        static void delete(String accountId) { }
    }
}
