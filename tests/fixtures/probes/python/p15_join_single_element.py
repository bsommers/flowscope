# probe: join-single-element
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    cmd = "ping -c 1 " + "".join([host])
    return subprocess.check_output(cmd, shell=True)
