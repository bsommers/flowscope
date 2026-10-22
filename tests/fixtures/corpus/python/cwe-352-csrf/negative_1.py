def transfer_funds(session_user, session_csrf_token, request_csrf_token, to_account, amount):
    if session_csrf_token != request_csrf_token:
        raise PermissionError("invalid CSRF token")
    _ledger_transfer(session_user, to_account, amount)


def _ledger_transfer(from_user, to_account, amount):
    pass
