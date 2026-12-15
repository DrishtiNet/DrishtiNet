#!/usr/bin/env python3
"""Minimal HTTP server for DrishtiNet frontend demo."""
import http.server, socketserver, os, sys

PORT = 5173
DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(DIR)

Handler = http.server.SimpleHTTPRequestHandler
Handler.extensions_map.update({".js": "application/javascript", ".tsx": "application/javascript"})

with socketserver.TCPServer(("", PORT), Handler) as httpd:
    print(f"Serving DrishtiNet frontend at http://localhost:{PORT}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        sys.exit(0)
