import html


def render_greeting(username):
    escaped = html.escape(username)
    return f"<h1>Welcome, {escaped}</h1>"
