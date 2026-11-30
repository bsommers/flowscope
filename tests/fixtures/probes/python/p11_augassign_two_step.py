# probe: augassign-two-step
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    cmd = ""
    cmd += "ping -c 1 "
    cmd += host
    return subprocess.check_output(cmd, shell=True)
