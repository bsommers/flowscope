# probe: lambda-param
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    build = lambda h: "ping -c 1 " + h
    cmd = build(host)
    return subprocess.check_output(cmd, shell=True)
