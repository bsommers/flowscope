package vuln_variant_1

func AllocateBuffer(requestedSize int) []byte {
	// GOLD: CWE-020
	return make([]byte, requestedSize)
}
