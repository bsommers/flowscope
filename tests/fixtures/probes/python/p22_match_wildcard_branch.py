# probe: match-wildcard-branch
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    mode = request.args.get("mode", "")
    match mode:
        case "quiet":
            cmd = "true"
        case _:
            cmd = "ping -c 1 " + host
    return subprocess.check_output(cmd, shell=True)
