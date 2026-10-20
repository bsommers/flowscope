def authenticate(username, password, client_claims_authenticated):
    return _check_auth(client_claims_authenticated)


def _check_auth(client_claims_authenticated):
    # GOLD: CWE-287
    return client_claims_authenticated
