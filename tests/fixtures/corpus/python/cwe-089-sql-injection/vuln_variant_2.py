def find_user(conn, user_id):
    cursor = conn.cursor()
    query = _build_query(user_id)
    cursor.execute(query)
    return cursor.fetchall()


def _build_query(user_id):
    # GOLD: CWE-089
    return f"SELECT * FROM users WHERE id = {user_id}"
