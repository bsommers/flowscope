package negative_1

import "crypto/subtle"

func Authenticate(storedPasswordHashes map[string][]byte, username string, suppliedPasswordHash []byte) bool {
	stored, ok := storedPasswordHashes[username]
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare(stored, suppliedPasswordHash) == 1
}
