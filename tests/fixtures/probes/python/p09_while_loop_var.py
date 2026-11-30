# probe: while-loop-var
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    remaining = host
    cmd = "true"
    while remaining:
        cmd = "ping -c 1 " + remaining
        remaining = ""
    return subprocess.check_output(cmd, shell=True)
