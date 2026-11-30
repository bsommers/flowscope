# probe: match-capture-subject
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    match host:
        case "localhost":
            cmd = "true"
        case other:
            cmd = "ping -c 1 " + other
    return subprocess.check_output(cmd, shell=True)
