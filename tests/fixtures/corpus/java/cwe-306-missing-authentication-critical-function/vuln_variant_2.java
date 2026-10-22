public class vuln_variant_2 {
    public void resetAllPasswords() {
        performReset();
    }

    private void performReset() {
        // GOLD: CWE-306
        UserStore.resetAllPasswordsToDefault();
    }

    static class UserStore {
        static void resetAllPasswordsToDefault() { }
    }
}
