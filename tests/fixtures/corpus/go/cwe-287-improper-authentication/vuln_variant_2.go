package vuln_variant_2

func Authenticate(username, password string, clientClaimsAuthenticated bool) bool {
	return checkAuth(clientClaimsAuthenticated)
}

func checkAuth(clientClaimsAuthenticated bool) bool {
	// GOLD: CWE-287
	return clientClaimsAuthenticated
}
