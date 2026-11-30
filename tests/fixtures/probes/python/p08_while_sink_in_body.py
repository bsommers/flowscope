# probe: while-sink-in-body
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    out = b""
    while host:
        out = subprocess.check_output("ping -c 1 " + host, shell=True)
        break
    return out
