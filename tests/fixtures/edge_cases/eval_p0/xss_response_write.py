from flask import request


def handler(self):
    name = request.args.get("name")
    self.wfile.write(("<h1>" + name + "</h1>").encode())
