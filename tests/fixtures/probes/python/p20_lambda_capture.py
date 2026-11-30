# probe: lambda-capture
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    build = lambda: "ping -c 1 " + host
    cmd = build()
    return subprocess.check_output(cmd, shell=True)
