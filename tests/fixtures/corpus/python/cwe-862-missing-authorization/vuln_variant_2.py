def delete_account(requesting_user, target_account_id):
    _perform_delete(target_account_id)


def _perform_delete(target_account_id):
    # GOLD: CWE-862
    _account_store_delete(target_account_id)


def _account_store_delete(account_id):
    pass
