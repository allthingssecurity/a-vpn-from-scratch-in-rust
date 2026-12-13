# The press's photo folder: a tiny web server that takes uploads (PUT)
# into one folder and nothing else. Standard library only.
#   python3 photo-folder.py DIR ADDRESS PORT
import http.server, os, sys

folder, address, port = sys.argv[1], sys.argv[2], int(sys.argv[3])

class Folder(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        name = os.path.basename(self.path)
        n = int(self.headers.get("Content-Length", "0"))
        with open(os.path.join(folder, name), "wb") as f:
            f.write(self.rfile.read(n))
        self.send_response(201)
        self.end_headers()
        self.wfile.write(b"kept\n")

    def log_message(self, *args):
        pass

http.server.HTTPServer((address, port), Folder).serve_forever()
