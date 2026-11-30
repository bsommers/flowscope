# probe: augassign-tainted-lhs
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    arg = host
    arg += " -W 1"
    cmd = "ping -c 1 " + arg
    return subprocess.check_output(cmd, shell=True)
