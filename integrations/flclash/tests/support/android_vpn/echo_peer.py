import socketserver
import threading


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, socket = self.request
        socket.sendto(data, self.client_address)


if __name__ == "__main__":
    address = ("127.0.0.1", 17720)
    with socketserver.ThreadingTCPServer(address, TcpEcho) as tcp:
        with socketserver.UDPServer(address, UdpEcho) as udp:
            threading.Thread(target=udp.serve_forever, daemon=True).start()
            print("meow-rs Android fixture TCP and UDP peer ready", flush=True)
            tcp.serve_forever()
