package vuln_variant_1

import "os"

func CreateSecretFile(path string, content []byte) error {
	// GOLD: CWE-276
	return os.WriteFile(path, content, 0777)
}
