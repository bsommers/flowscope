import requests
import shlex


def entry(host):
    safe = shlex.quote(host)
    requests.post("http://shipping/labels", safe)
