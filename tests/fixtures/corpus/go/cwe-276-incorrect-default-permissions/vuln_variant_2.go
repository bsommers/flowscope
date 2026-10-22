package vuln_variant_2

import "os"

func CreateSecretFile(path string, content []byte) error {
	return writeWithPermissions(path, content)
}

func writeWithPermissions(path string, content []byte) error {
	// GOLD: CWE-276
	return os.WriteFile(path, content, 0777)
}
