# probe: elif-second-branch
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    mode = request.args.get("mode", "")
    if mode == "off":
        cmd = "true"
    elif mode == "idle":
        cmd = "true"
    elif mode == "ping":
        cmd = "ping -c 1 " + host
    else:
        cmd = "false"
    return subprocess.check_output(cmd, shell=True)
