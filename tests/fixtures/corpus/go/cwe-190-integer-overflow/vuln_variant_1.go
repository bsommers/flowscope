package vuln_variant_1

func AllocateBatch(itemCount, itemSize int32) []byte {
	// GOLD: CWE-190
	totalSize := itemCount * itemSize
	return make([]byte, totalSize)
}
