package negative_1

import (
	"errors"
	"os"
	"strings"
)

var allowedExtensions = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".pdf": true}

func SaveUpload(uploadDir, filename string, content []byte) error {
	lower := strings.ToLower(filename)
	allowed := false
	for ext := range allowedExtensions {
		if strings.HasSuffix(lower, ext) {
			allowed = true
			break
		}
	}
	if !allowed {
		return errors.New("file type not allowed")
	}
	return os.WriteFile(uploadDir+"/"+filename, content, 0644)
}
