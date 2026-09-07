import requests


def entry(x, y):
    requests.post("http://shipping/labels", x, y)
