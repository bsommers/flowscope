package negative_1

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func ReadUserFile(baseDir, userFilename string) ([]byte, error) {
	base, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, err
	}
	full, err := filepath.Abs(filepath.Join(base, userFilename))
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(full, base+string(os.PathSeparator)) {
		return nil, errors.New("path traversal attempt blocked")
	}
	return os.ReadFile(full)
}
