import os
import exec_pb2_grpc as pb2_grpc


class ExecServicer(pb2_grpc.ExecServiceServicer):
    def Execute(self, request, context):
        os.system(request)
