# probe: join-list-literal
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    cmd = " ".join(["ping", "-c", "1", host])
    return subprocess.check_output(cmd, shell=True)
