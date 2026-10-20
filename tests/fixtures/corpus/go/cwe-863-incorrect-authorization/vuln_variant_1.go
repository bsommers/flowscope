package vuln_variant_1

import "errors"

func GetDocument(documentsByID map[string]string, requestingUser, documentID string) (string, error) {
	// GOLD: CWE-863
	content, ok := documentsByID[documentID]
	if !ok {
		return "", errors.New("not found")
	}
	return content, nil
}
