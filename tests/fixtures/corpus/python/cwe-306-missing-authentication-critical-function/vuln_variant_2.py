def reset_all_passwords():
    _perform_reset()


def _perform_reset():
    # GOLD: CWE-306
    _user_store_reset_all_passwords_to_default()


def _user_store_reset_all_passwords_to_default():
    pass
