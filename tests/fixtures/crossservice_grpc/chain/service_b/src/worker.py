from myapp import app
import exec_pb2_grpc as pb2_grpc


@app.route("/forward")
def handler(request):
    stub = pb2_grpc.ExecServiceStub(None)
    stub.Execute(request)
