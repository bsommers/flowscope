import requests


def entry(cmd):
    requests.post("http://worker/forward", cmd)
