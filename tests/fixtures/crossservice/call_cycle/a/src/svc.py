import os
import requests
from myapp import app


@app.route("/a")
def handler_a(request):
    if request == "sink":
        os.system(request)
    else:
        requests.post("http://b/b", request)
