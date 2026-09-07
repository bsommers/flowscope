import requests


def entry():
    requests.post("http://shipping/labels", "localhost")
