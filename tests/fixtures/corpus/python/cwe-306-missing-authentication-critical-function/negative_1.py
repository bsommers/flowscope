def reset_all_passwords(session):
    if session is None or not session.get("valid") or not session.get("is_admin"):
        raise PermissionError("authenticated admin session required")
    _user_store_reset_all_passwords_to_default()


def _user_store_reset_all_passwords_to_default():
    pass
