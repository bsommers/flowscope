package vuln_variant_2

func AllocateBuffer(requestedSize int) []byte {
	return newBuffer(requestedSize)
}

func newBuffer(size int) []byte {
	// GOLD: CWE-020
	return make([]byte, size)
}
