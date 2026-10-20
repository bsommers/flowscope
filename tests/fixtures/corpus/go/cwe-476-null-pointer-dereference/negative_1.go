package negative_1

type User struct {
	Name string
}

func GetUsernameLength(usersByID map[string]*User, userID string) int {
	user := usersByID[userID]
	if user == nil {
		return 0
	}
	return len(user.Name)
}
