import requests


def entry(host):
    requests.post("http://svc/shared", host)
