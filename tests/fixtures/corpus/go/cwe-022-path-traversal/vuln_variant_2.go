package vuln_variant_2

import "os"

func ReadUserFile(baseDir, userFilename string) ([]byte, error) {
	path := resolvePath(baseDir, userFilename)
	return os.ReadFile(path)
}

func resolvePath(baseDir, userFilename string) string {
	// GOLD: CWE-022
	return baseDir + "/" + userFilename
}
