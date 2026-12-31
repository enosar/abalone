#!/usr/local/bin/python3.11
"""Bounded HTTP fixtures for clients inside the no-NIC FreeBSD audit guest."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def respond(self, status, body, *, head=False, headers=()):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        if not head:
            self.wfile.write(body)
        self.close_connection = True

    def get_response(self, *, head=False):
        path = self.path.split("?", 1)[0]
        if path == "/input":
            self.respond(200, b"alpha\n", head=head)
        elif path == "/data.json":
            self.respond(200, b'{"key":"value","n":2}\n', head=head)
        elif path == "/redirect":
            self.respond(302, b"redirect\n", head=head, headers=(("Location", "/input"),))
        elif path == "/status/500":
            self.respond(500, b"fixture error\n", head=head)
        else:
            self.respond(404, b"missing\n", head=head)

    def do_GET(self):
        self.get_response()

    def do_HEAD(self):
        self.get_response(head=True)

    def upload(self):
        if self.headers.get("Transfer-Encoding"):
            self.respond(400, b"fixture requires Content-Length\n")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.respond(400, b"invalid length\n")
            return
        if not 0 <= length <= 65536:
            self.respond(413, b"fixture upload too large\n")
            return
        body = self.rfile.read(length)
        if len(body) != length:
            self.respond(400, b"short upload\n")
            return
        self.respond(200, b"ok\n")

    def do_POST(self):
        self.upload()

    def do_PUT(self):
        self.upload()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ready", required=True, help="guest readiness FIFO")
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", 18080), FixtureHandler)
    server.daemon_threads = True
    with open(args.ready, "w", encoding="ascii") as ready:
        ready.write("HTTP_READY 127.0.0.1:18080\n")
    with server:
        server.serve_forever()


if __name__ == "__main__":
    main()
