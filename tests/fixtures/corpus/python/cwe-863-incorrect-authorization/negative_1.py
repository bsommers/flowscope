def get_document(documents_by_id, requesting_user, document_id):
    doc = documents_by_id.get(document_id)
    if doc is None:
        raise LookupError("not found")
    if doc["owner_id"] != requesting_user:
        raise PermissionError("requesting user does not own this document")
    return doc["content"]
