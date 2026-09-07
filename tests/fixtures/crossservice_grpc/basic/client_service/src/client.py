import payment_pb2_grpc as pb2_grpc


def entry(user_input):
    stub = pb2_grpc.PaymentServiceStub(None)
    stub.ProcessPayment(user_input)
