# probe: elif-sink-in-body
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    mode = request.args.get("mode", "")
    if mode == "off":
        return b""
    elif mode == "ping":
        return subprocess.check_output("ping -c 1 " + host, shell=True)
    return b""
