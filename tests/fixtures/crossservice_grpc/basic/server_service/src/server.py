import os
import payment_pb2_grpc as pb2_grpc


class PaymentServicer(pb2_grpc.PaymentServiceServicer):
    def ProcessPayment(self, request, context):
        os.system(f"process-payment {request}")
