package vuln_variant_1

type User struct {
	Name string
}

func GetUsernameLength(usersByID map[string]*User, userID string) int {
	user := usersByID[userID]
	// GOLD: CWE-476
	return len(user.Name)
}
