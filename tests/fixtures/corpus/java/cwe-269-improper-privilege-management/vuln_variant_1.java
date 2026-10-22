public class vuln_variant_1 {
    public void runTask() {
        // GOLD: CWE-269
        PrivilegeManager.dropPrivileges();
        PrivilegeManager.executeUserTask();
    }

    static class PrivilegeManager {
        static boolean dropPrivileges() { return false; }
        static void executeUserTask() { }
    }
}
