public class vuln_variant_2 {
    public boolean authenticate(String username, String password, boolean clientClaimsAuthenticated) {
        return checkAuth(clientClaimsAuthenticated);
    }

    private boolean checkAuth(boolean clientClaimsAuthenticated) {
        // GOLD: CWE-287
        return clientClaimsAuthenticated;
    }
}
