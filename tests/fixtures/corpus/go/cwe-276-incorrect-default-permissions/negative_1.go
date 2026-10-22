package negative_1

import "os"

func CreateSecretFile(path string, content []byte) error {
	return os.WriteFile(path, content, 0600)
}
