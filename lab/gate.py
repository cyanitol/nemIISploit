#!/usr/bin/env python3
"""Raw TCP gate: forwards to the lab VM but 400s request-targets over a limit.

Usage: gate.py <listen_port> <max_target_bytes> [upstream_port]
Responds like an Envoy-style intermediary: empty-body 400, Server: envoy.
"""
import socket
import sys
import threading

LISTEN = int(sys.argv[1])
LIMIT = int(sys.argv[2])
UPSTREAM = ("127.0.0.1", int(sys.argv[3]) if len(sys.argv) > 3 else 8080)


def handle(client):
    try:
        client.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(65536)
            if not chunk:
                return
            data += chunk
        request_line = data.split(b"\r\n", 1)[0].decode("latin-1")
        target = request_line.split(" ")[1] if " " in request_line else ""
        if len(target) > LIMIT:
            client.sendall(
                b"HTTP/1.1 400 Bad Request\r\n"
                b"Server: envoy\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n"
            )
            return
        upstream = socket.create_connection(UPSTREAM, timeout=10)
        upstream.sendall(data)
        while True:
            chunk = upstream.recv(65536)
            if not chunk:
                break
            client.sendall(chunk)
        upstream.close()
    except OSError:
        pass
    finally:
        client.close()


server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", LISTEN))
server.listen(16)
print(f"gate on {LISTEN} -> {UPSTREAM}, limit {LIMIT} bytes", flush=True)
while True:
    conn, _ = server.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
