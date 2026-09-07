import os
from myapp import app


@app.route("/labels")
def handler(request):
    os.system(f"label-tool --dest {request}")
