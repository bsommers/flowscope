public class vuln_variant_1 {
    // GOLD: CWE-306
    public void resetAllPasswords() {
        UserStore.resetAllPasswordsToDefault();
    }

    static class UserStore {
        static void resetAllPasswordsToDefault() { }
    }
}
