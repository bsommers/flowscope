import requests


def entry(host):
    requests.post("http://shipping/labels", host)
