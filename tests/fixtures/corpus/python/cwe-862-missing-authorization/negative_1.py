def delete_account(requesting_user, requesting_user_is_admin, target_account_id):
    if not requesting_user_is_admin:
        raise PermissionError("requesting user lacks admin role")
    _account_store_delete(target_account_id)


def _account_store_delete(account_id):
    pass
