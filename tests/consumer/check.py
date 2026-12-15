"""Exercise exact on-wire requests from a separate executable. No credentials."""
from pathlib import Path
import socket
import subprocess
import sys


def exchange(listener, expected, response, wait_for_close=False):
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(3)
        received = bytearray()
        while len(received) < len(expected):
            chunk = conn.recv(65536)
            if not chunk:
                raise RuntimeError("short request")
            received.extend(chunk)
        if received != expected:
            raise RuntimeError(f"unexpected wire image {received!r}")
        conn.sendall(response)
        if wait_for_close:
            try:
                if conn.recv(1):
                    raise RuntimeError("unexpected bytes after request")
            except ConnectionResetError:
                # A deliberate stop can close a socket with unread data.
                pass


def run(binary):
    linked = subprocess.check_output(["otool", "-L", binary], text=True)
    for name in ("libcurl", "libssl", "libcrypto"):
        if name in linked:
            raise RuntimeError(f"unexpected runtime dependency {name}")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(5)
        listener.listen()
        host = f"127.0.0.1:{listener.getsockname()[1]}"
        with subprocess.Popen([binary, host], env={}) as process:
            try:
                exchange(listener, (
                    "PUT /bucket/a%2Fb/%e6%9d%b1?part=2&part=1&x=%2B HTTP/1.1\r\n"
                    f"Host: {host}\r\nX-Test: first\r\nX-Test: second\r\n"
                    "Authorization: synthetic-signature\r\nContent-Length: 4\r\n"
                    "Connection: close\r\n\r\n"
                ).encode() + bytes([0, 255, 127, 10]), (
                    "HTTP/1.1 307 Temporary Redirect\r\n"
                    f"Location: http://{host}/do-not-follow\r\n"
                    "Content-Length: 5\r\n\r\nmoved"
                ).encode())
                payload = '{"prompt":"東京"}'.encode()
                exchange(listener, (
                    f"POST /v1/messages HTTP/1.1\r\nHost: {host}\r\n"
                    f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode() + payload, (
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                    + b"".join(b"1\r\n" + bytes([b]) + b"\r\n" for b in "東京".encode())
                    + b"0\r\n\r\n"
                ))
                for suffix in (b"", b"2\r\nBC\r\n0\r\n\r\n"):
                    # The first peer waits for cancellation without returning
                    # another byte. The second overshoots the cap by one.
                    exchange(listener, (
                        "PATCH /v1/messages?x=1&x=2 HTTP/1.1\r\n"
                        f"Host: {host}\r\nContent-Type: application/json\r\n"
                        "Content-Length: 2\r\nConnection: close\r\n\r\n{}"
                    ).encode(), (
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        b"1\r\nA\r\n" + suffix
                    ), wait_for_close=True)
                code = process.wait(timeout=5)
                if code != 0:
                    raise RuntimeError(f"client exited {code}")
            finally:
                if process.poll() is None:
                    process.kill()
    print("wire, redirect policy, binary upload, UTF-8 chunking, PATCH, stream stop/limit and linkage OK")


run(Path(sys.argv[1]).resolve())
