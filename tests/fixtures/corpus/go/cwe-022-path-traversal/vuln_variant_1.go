package vuln_variant_1

import "os"

func ReadUserFile(baseDir, userFilename string) ([]byte, error) {
	// GOLD: CWE-022
	return os.ReadFile(baseDir + "/" + userFilename)
}
