def get_document(documents_by_id, requesting_user, document_id):
    # GOLD: CWE-863
    if document_id not in documents_by_id:
        raise LookupError("not found")
    return documents_by_id[document_id]
