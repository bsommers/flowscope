def find_user(conn, user_id):
    cursor = conn.cursor()
    # GOLD: CWE-089
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    return cursor.fetchall()
