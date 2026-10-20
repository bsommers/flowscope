package vuln_variant_1

import (
	"bytes"
	"encoding/gob"
)

func DeserializeSession(untrustedBytes []byte) (map[string]interface{}, error) {
	var result map[string]interface{}
	dec := gob.NewDecoder(bytes.NewReader(untrustedBytes))
	// GOLD: CWE-502
	err := dec.Decode(&result)
	return result, err
}
