#!/usr/bin/env python3
"""Keelson's demo server.

Serves the step of the demo that target/demo/www/live points at, as
`python3 -m http.server` would, and plays the Director receiving version
manifests: each PUT to /director/manifest is kept, numbered in order of
arrival, in the directory named second (DECISIONS D30). demo/run-step.sh
checks each one with `keelson-repo check-manifest`. A manifest is a few
kilobytes; at most MAX_KEPT are kept, so nobody can fill the disk with them.

usage: demo/server.py ROOT RECEIVED
"""

import functools
import http.server
import os
import sys
import threading

ADDRESS = ("192.168.122.1", 8080)
LIMIT = 64 * 1024
MAX_KEPT = 1000


class Handler(http.server.SimpleHTTPRequestHandler):
    received = ""
    numbering = threading.Lock()

    def do_PUT(self):
        if self.path != "/director/manifest":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_error(411)
            return
        if not 0 < length <= LIMIT:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        # Numbering and writing under one lock, so that two manifests
        # arriving together cannot take the same number.
        with self.numbering:
            number = len(os.listdir(self.received)) + 1
            if number > MAX_KEPT:
                self.send_error(507)
                return
            with open(os.path.join(self.received, f"manifest-{number:04d}.json"), "xb") as out:
                out.write(body)
        self.send_response(204)
        self.end_headers()


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    root, received = sys.argv[1], sys.argv[2]
    os.makedirs(received, exist_ok=True)
    Handler.received = received
    handler = functools.partial(Handler, directory=root)
    with http.server.ThreadingHTTPServer(ADDRESS, handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
