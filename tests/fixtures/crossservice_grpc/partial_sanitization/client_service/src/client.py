import payment_pb2_grpc as pb2_grpc


def entry(card, user_id):
    stub = pb2_grpc.PaymentServiceStub(None)
    stub.ProcessPayment(card, user_id)
