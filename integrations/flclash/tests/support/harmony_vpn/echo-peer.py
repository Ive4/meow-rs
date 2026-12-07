import socketserver
import sys
import threading

class Tcp(socketserver.BaseRequestHandler):
    def handle(self):
        while payload := self.request.recv(4096):
            self.request.sendall(payload)

class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        sock.sendto(payload, self.client_address)

address = (sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1", int(sys.argv[1]))
with socketserver.ThreadingTCPServer(address, Tcp) as tcp, socketserver.ThreadingUDPServer(address, Udp) as udp:
    threading.Thread(target=udp.serve_forever, daemon=True).start()
    print(f"TCP and UDP echo listening on {address[0]}:{address[1]}", flush=True)
    tcp.serve_forever()
