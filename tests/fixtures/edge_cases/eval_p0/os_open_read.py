import os
from flask import request


def read_file():
    name = request.args.get("name")
    fd = os.open("/srv/data/" + name, os.O_RDONLY)
    return os.read(fd, 100)
