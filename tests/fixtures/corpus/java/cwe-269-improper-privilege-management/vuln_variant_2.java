public class vuln_variant_2 {
    public void runTask() {
        dropPrivilegesUnchecked();
        PrivilegeManager.executeUserTask();
    }

    private void dropPrivilegesUnchecked() {
        // GOLD: CWE-269
        PrivilegeManager.dropPrivileges();
    }

    static class PrivilegeManager {
        static boolean dropPrivileges() { return false; }
        static void executeUserTask() { }
    }
}
