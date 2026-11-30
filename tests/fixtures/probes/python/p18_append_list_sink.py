# probe: append-list-sink
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    args = ["ping", "-c", "1"]
    args.append(host)
    return subprocess.check_output(args)
