import requests
from myapp import app


@app.route("/b")
def handler_b(request):
    requests.post("http://a/a", request)
