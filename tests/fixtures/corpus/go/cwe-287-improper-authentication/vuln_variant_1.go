package vuln_variant_1

func Authenticate(username, password string, clientClaimsAuthenticated bool) bool {
	// GOLD: CWE-287
	return clientClaimsAuthenticated
}
