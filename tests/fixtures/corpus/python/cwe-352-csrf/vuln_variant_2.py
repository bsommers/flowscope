def transfer_funds(session_user, to_account, amount):
    _handle_transfer(session_user, to_account, amount)


def _handle_transfer(session_user, to_account, amount):
    # GOLD: CWE-352
    _ledger_transfer(session_user, to_account, amount)


def _ledger_transfer(from_user, to_account, amount):
    pass
