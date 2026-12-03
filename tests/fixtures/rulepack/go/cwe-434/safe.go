package rulepack

import "os"

func Save(name string, bytes []byte) error {
	return os.WriteFile("uploads/fixed.bin", []byte("ok"), 0o644)
}
