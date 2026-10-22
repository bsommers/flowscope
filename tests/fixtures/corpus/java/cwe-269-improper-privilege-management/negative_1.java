public class negative_1 {
    public void runTask() {
        boolean dropped = PrivilegeManager.dropPrivileges();
        if (!dropped) {
            throw new SecurityException("failed to drop privileges; aborting task");
        }
        PrivilegeManager.executeUserTask();
    }

    static class PrivilegeManager {
        static boolean dropPrivileges() { return false; }
        static void executeUserTask() { }
    }
}
