package rulepack

import "os"

func save(dir, name string, content []byte) error {
	return os.WriteFile(dir+"/"+name, content, 0o644)
}
