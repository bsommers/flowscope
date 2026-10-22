package negative_1

import "encoding/json"

func DeserializeSession(untrustedBytes []byte) (map[string]interface{}, error) {
	var result map[string]interface{}
	err := json.Unmarshal(untrustedBytes, &result)
	return result, err
}
