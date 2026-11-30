# probe: match-sink-in-case
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    mode = request.args.get("mode", "")
    match mode:
        case "run":
            return subprocess.check_output("ping -c 1 " + host, shell=True)
        case _:
            return b""
