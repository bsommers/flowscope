package vuln_variant_2

func AllocateBatch(itemCount, itemSize int32) []byte {
	totalSize := computeTotalSize(itemCount, itemSize)
	return make([]byte, totalSize)
}

func computeTotalSize(itemCount, itemSize int32) int32 {
	// GOLD: CWE-190
	return itemCount * itemSize
}
