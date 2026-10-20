package vuln_variant_2

type User struct {
	Name string
}

func GetUsernameLength(usersByID map[string]*User, userID string) int {
	user := usersByID[userID]
	return lengthOf(user)
}

func lengthOf(user *User) int {
	// GOLD: CWE-476
	return len(user.Name)
}
