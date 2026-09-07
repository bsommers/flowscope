import payment_pb2_grpc as pb2_grpc


def entry():
    stub = pb2_grpc.PaymentServiceStub(None)
    stub.ProcessPayment("constant-clean-string")
