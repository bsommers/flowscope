import os
import shlex
from myapp import app


@app.route("/labels")
def handler(request):
    safe = shlex.quote(request)
    os.system(f"label-tool --dest {safe}")
