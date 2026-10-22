package negative_1

import "errors"

type Document struct {
	OwnerID string
	Content string
}

func GetDocument(documentsByID map[string]Document, requestingUser, documentID string) (string, error) {
	doc, ok := documentsByID[documentID]
	if !ok {
		return "", errors.New("not found")
	}
	if doc.OwnerID != requestingUser {
		return "", errors.New("requesting user does not own this document")
	}
	return doc.Content, nil
}
