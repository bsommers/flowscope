import os
from myapp import app


@app.route("/shared")
def handler(request):
    os.system(request)
