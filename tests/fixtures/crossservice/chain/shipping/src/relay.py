import requests
from myapp import app


@app.route("/labels")
def relay(request):
    requests.post("http://carrier/deliver", request)
