import os
from flask import request


def save_note():
    note = request.args.get("note")
    with open("/tmp/notes.txt", "w") as f:
        f.write("<b>" + note + "</b>")
    fd = os.open("/tmp/n2", os.O_WRONLY)
    os.write(fd, ("<i>" + note + "</i>").encode())
    return "ok"
