package vuln_variant_1

import "os"

func SaveUpload(uploadDir, filename string, content []byte) error {
	// GOLD: CWE-434
	return os.WriteFile(uploadDir+"/"+filename, content, 0644)
}
