package vuln_variant_2

import "errors"

func GetDocument(documentsByID map[string]string, requestingUser, documentID string) (string, error) {
	if err := checkAccess(documentsByID, documentID); err != nil {
		return "", err
	}
	return documentsByID[documentID], nil
}

func checkAccess(documentsByID map[string]string, documentID string) error {
	// GOLD: CWE-863
	if _, ok := documentsByID[documentID]; !ok {
		return errors.New("not found")
	}
	return nil
}
