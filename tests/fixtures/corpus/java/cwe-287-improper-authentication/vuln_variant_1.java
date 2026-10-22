public class vuln_variant_1 {
    public boolean authenticate(String username, String password, boolean clientClaimsAuthenticated) {
        // GOLD: CWE-287
        return clientClaimsAuthenticated;
    }
}
