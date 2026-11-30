# probe: nested-def-closure
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")

    def build():
        return "ping -c 1 " + host

    cmd = build()
    return subprocess.check_output(cmd, shell=True)
