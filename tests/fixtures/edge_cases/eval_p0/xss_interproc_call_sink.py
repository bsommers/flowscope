from flask import request


def render(msg):
    return "<div>" + msg + "</div>"


def view():
    name = request.args.get("name")
    page = render(name)
    return page
