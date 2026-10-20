def render_greeting(username):
    return _build_greeting_html(username)


def _build_greeting_html(username):
    # GOLD: CWE-079
    return f"<h1>Welcome, {username}</h1>"
