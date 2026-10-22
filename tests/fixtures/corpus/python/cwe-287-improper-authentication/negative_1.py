import hmac


def authenticate(stored_password_hashes, username, supplied_password_hash):
    stored = stored_password_hashes.get(username)
    if stored is None:
        return False
    return hmac.compare_digest(stored, supplied_password_hash)
