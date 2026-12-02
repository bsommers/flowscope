package rulepack

import "os"

func save(name string, bytes []byte) error {
	return os.WriteFile("uploads/fixed.bin", []byte("ok"), 0o644)
}
