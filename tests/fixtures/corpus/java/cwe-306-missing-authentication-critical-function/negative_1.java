public class negative_1 {
    public void resetAllPasswords(AdminSession session) {
        if (session == null || !session.isValid() || !session.isAdmin()) {
            throw new SecurityException("authenticated admin session required");
        }
        UserStore.resetAllPasswordsToDefault();
    }

    static class AdminSession {
        boolean isValid() { return false; }
        boolean isAdmin() { return false; }
    }

    static class UserStore {
        static void resetAllPasswordsToDefault() { }
    }
}
