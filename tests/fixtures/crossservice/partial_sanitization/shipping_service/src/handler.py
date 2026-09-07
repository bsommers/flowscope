import os
import shlex
from myapp import app


@app.route("/labels")
def handler(a, b):
    safe_a = shlex.quote(a)
    os.system(f"cmd {safe_a} {b}")
