package rulepack

import "os"

func Save(dir, name string, content []byte) error {
	return os.WriteFile(dir+"/"+name, content, 0o644)
}
