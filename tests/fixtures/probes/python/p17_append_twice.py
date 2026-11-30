# probe: append-twice
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    args = []
    args.append("ping -c 1")
    args.append(host)
    cmd = " ".join(args)
    return subprocess.check_output(cmd, shell=True)
