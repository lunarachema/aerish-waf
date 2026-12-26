# The application behind the WAF in tests/server: answers everything, and remembers what
# reached it. Python, because every Linux server has it.   python3 app.py PORT
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

seen = []


class App(BaseHTTPRequestHandler):
    def __getattr__(self, name):  # any method: GET, POST, TRACK ...
        if name.startswith("do_"):
            return self.answer
        raise AttributeError(name)

    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/__seen":
            text = json.dumps(seen)
        else:
            seen.append({"method": self.command, "path": self.path, "from": self.headers.get("X-Forwarded-For")})
            del seen[:-5000]
            text = "the shop answers " + self.path.split("?")[0] + "\n"
            if self.path == "/pelanggan":
                text = "NIK 3174051708990003\n"
        body = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), App).serve_forever()
