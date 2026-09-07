import os
import shlex
import payment_pb2_grpc as pb2_grpc


class PaymentServicer(pb2_grpc.PaymentServiceServicer):
    def ProcessPayment(self, request, context):
        safe = shlex.quote(request)
        os.system(safe)
