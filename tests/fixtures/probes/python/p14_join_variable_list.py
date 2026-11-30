# probe: join-variable-list
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    parts = ["ping", "-c", "1", host]
    cmd = " ".join(parts)
    return subprocess.check_output(cmd, shell=True)
