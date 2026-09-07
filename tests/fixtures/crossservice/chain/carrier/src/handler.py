import os
from myapp import app


@app.route("/deliver")
def deliver(request):
    os.system(f"deliver-tool --dest {request}")
