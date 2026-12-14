"""Inside Docker --network none, relay the local scanner proxy over a Unix socket.

Only the host-side scope verifier is allowed to connect to the real target.
"""
import selectors
import socket
import socketserver
import subprocess
import sys
import threading


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
            upstream.connect("/work/gateway.sock")
            with selectors.DefaultSelector() as selector:
                selector.register(self.request, selectors.EVENT_READ, upstream)
                selector.register(upstream, selectors.EVENT_READ, self.request)
                while True:
                    ready = selector.select(timeout=30)
                    if not ready:
                        return
                    for key, _ in ready:
                        try:
                            data = key.fileobj.recv(65536)
                            if not data:
                                return
                            key.data.sendall(data)
                        except OSError:
                            return


class Bridge(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    with Bridge(("127.0.0.1", 8787), Relay) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        result = subprocess.run(sys.argv[1:], check=False)
        server.shutdown()
    raise SystemExit(result.returncode)
