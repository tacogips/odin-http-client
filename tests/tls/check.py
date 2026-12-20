"""Offline TLS fixture for odin/http. Loopback only, no external network.

Only the test fixture uses the macOS openssl command. No system trust edits.
Every case is a finite scripted peer on an ephemeral 127.0.0.1 port, joined
before the case returns. Cases:

  untrusted, wrong-host   real certificate validation failures
  patch-stream            PATCH with automatic Host, stop before final chunk
  trusted                 success, then the client must send close_notify
  garbage, reset          a non-TLS peer and a TCP reset are not validation
                          failures
  stall                   a silent peer is bounded by the connect budget
  truncated               close_notify before the declared length
  body-stall              a stalled body is bounded by the idle budget
"""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import os
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from unittest.mock import patch


def issue(directory, label, address):
    def openssl(*args):
        subprocess.run(["/usr/bin/openssl", *args], cwd=directory, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    key = label + ".key"
    csr = label + ".csr"
    cert = label + ".pem"
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
            "-out", csr, "-subj", "/CN=" + label)
    ext = directory / (label + ".ext")
    if address:
        ext.write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                       "keyUsage=digitalSignature,keyEncipherment\nauthorityKeyIdentifier=keyid:always\n"
                       "subjectAltName=IP:" + address + "\n")
        issuer = ["-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial"]
    else:
        ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                       "subjectKeyIdentifier=hash\n")
        issuer = ["-signkey", key]
    openssl("x509", "-req", "-in", csr, "-out", cert, "-days", "1", "-sha256",
            "-extfile", ext.name, *issuer)


def start_client(listener, directory, mode):
    authority = f"127.0.0.1:{listener.getsockname()[1]}"
    return subprocess.Popen([".raven/tls-client", authority, directory / "root.pem", mode])


def finish_client(client, mode, cutoff):
    result = client.wait(timeout=remaining(cutoff) / 1_000_000_000)
    remaining(cutoff)
    if result:
        raise AssertionError(f"TLS probe failed for {mode}")


def raw_case(directory, mode):
    """Peers that never speak TLS."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.setblocking(False)
        cutoff = time.monotonic_ns() + 5_000_000_000
        client = start_client(listener, directory, mode)
        try:
            raw, _ = io_before(listener, listener.accept, cutoff)
            with raw:
                raw.setblocking(False)
                io_before(raw, lambda: raw.recv(4096), cutoff)  # ClientHello
                if mode == "garbage":
                    send_before(raw, raw.send,
                                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", cutoff)
                    due = time.monotonic_ns() + 200_000_000
                    while (delay := due - time.monotonic_ns()) > 0:
                        time.sleep(min(delay, remaining(cutoff)) / 1_000_000_000)
                    remaining(cutoff)
                elif mode == "eof":
                    send_before(raw, raw.send, b"\x16\x03", cutoff)
                    io_before(raw, lambda: raw.shutdown(socket.SHUT_WR), cutoff)
                    finish_client(client, mode, cutoff)
                elif mode == "reset":
                    linger = struct.pack("ii", 1, 0)
                    io_before(raw, lambda: raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger), cutoff)
                elif mode == "stall":
                    finish_client(client, mode, cutoff)
            finish_client(client, mode, cutoff)
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()


def tls_case(directory, mode):
    label = "other" if mode == "wrong-host" else "loopback"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(directory / (label + ".pem"), directory / (label + ".key"))
    handshake_expected = mode in ("trusted", "patch-stream", "truncated", "body-stall")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.setblocking(False)
        cutoff = time.monotonic_ns() + 5_000_000_000
        client = start_client(listener, directory, mode)
        try:
            raw, _ = io_before(listener, listener.accept, cutoff)
            with raw:
                raw.setblocking(False)
                try:
                    with io_before(raw, lambda: ctx.wrap_socket(
                        raw, server_side=True, suppress_ragged_eofs=False,
                        do_handshake_on_connect=False,
                    ), cutoff) as conn:
                        io_before(conn, conn.do_handshake, cutoff)
                        if not handshake_expected:
                            raise AssertionError("unexpected TLS handshake success")
                        data = read_head_before(
                            lambda: io_before(conn, lambda: conn.recv(4096), cutoff), cutoff)
                        if mode == "patch-stream":
                            host = f"127.0.0.1:{listener.getsockname()[1]}"
                            expected = (
                                f"PATCH /%E6%9D%B1?x=%2B HTTP/1.1\r\nHost: {host}\r\n"
                                "Content-Length: 0\r\nConnection: close\r\n\r\n"
                            ).encode()
                            if data != expected:
                                raise AssertionError("unexpected TLS PATCH bytes")
                        else:
                            check_get(data)
                        if mode == "patch-stream":
                            send_before(conn, conn.send,
                                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n", cutoff)
                            if io_before(conn, lambda: conn.recv(1), cutoff) != b"":
                                raise AssertionError("expected clean TLS close on stream stop")
                        elif mode == "trusted":
                            send_before(conn, conn.send,
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n"
                                        + "日本語".encode(), cutoff)
                            if io_before(conn, lambda: conn.recv(1), cutoff) != b"":
                                raise AssertionError("unexpected data after response")
                        else:
                            send_before(conn, conn.send,
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc", cutoff)
                            if mode == "truncated":
                                try:
                                    io_before(conn, conn.unwrap, cutoff).close()
                                except OSError:
                                    pass
                            else:
                                finish_client(client, mode, cutoff)
                except (ssl.SSLError, ConnectionResetError):
                    if handshake_expected:
                        raise
            finish_client(client, mode, cutoff)
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()


TRAILER_CUT = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
               b"1\r\nA\r\n0\r\nX: ok\r\n\r")


def remaining(cutoff):
    ns = cutoff - time.monotonic_ns()
    if ns <= 0:
        raise AssertionError("TLS fixture cutoff expired")
    return ns


def wait_ready(conn, write, cutoff):
    while True:
        try:
            rd, wr, _ = select.select([] if write else [conn], [conn] if write else [],
                                      [], (remaining(cutoff) // 1000) / 1_000_000)
        except InterruptedError:
            continue
        remaining(cutoff)
        if (wr if write else rd):
            return


def io_before(conn, operation, cutoff, *, write=False):
    while True:
        remaining(cutoff)
        try:
            result = operation()
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError) as error:
            direction = (isinstance(error, ssl.SSLWantWriteError)
                         or (isinstance(error, BlockingIOError) and write))
            wait_ready(conn, direction, cutoff)
        except InterruptedError:
            continue
        except OSError:
            remaining(cutoff)
            raise
        else:
            try:
                remaining(cutoff)
            except AssertionError:
                # accept and unwrap can produce an owned socket.
                if isinstance(result, socket.socket):
                    result.close()
                elif isinstance(result, tuple) and isinstance(result[0], socket.socket):
                    result[0].close()
                raise
            return result


def send_before(conn, send, data, cutoff):
    pending = memoryview(data)
    while pending:
        count = io_before(conn, lambda: send(pending), cutoff, write=True)
        if count <= 0:
            raise AssertionError("TLS fixture write made no progress")
        pending = pending[count:]


def read_head_before(receive, cutoff):
    data = bytearray()
    while True:
        part = receive()
        remaining(cutoff)
        if not part or len(data) + len(part) > 65536:
            raise AssertionError("incomplete or oversized request")
        data.extend(part)
        if b"\r\n\r\n" in data:
            return data


def check_get(data):
    if not data.startswith(b"GET /%E6%9D%B1?x=%2B HTTP/1.1\r\n"):
        raise AssertionError("request target changed")


def expect_cutoff(operation):
    try:
        operation()
    except AssertionError as error:
        if str(error) == "TLS fixture cutoff expired":
            return
        raise
    raise AssertionError("operation accepted at or after cutoff")


def test_readiness_and_head_cutoff():
    reader, writer = socket.socketpair()
    with reader, writer:
        reader.setblocking(False)
        head = b"GET / HTTP/1.1\r\n\r\n"
        writer.sendall(head)
        cutoff = time.monotonic_ns() + 250_000_000
        assert read_head_before(lambda: io_before(reader, lambda: reader.recv(64), cutoff), cutoff) == head
        writer.sendall(head[:-1])
        cutoff = time.monotonic_ns() + 25_000_000
        expect_cutoff(lambda: read_head_before(
            lambda: io_before(reader, lambda: reader.recv(64), cutoff), cutoff))

        for wants_write in (False, True):
            tick, cutoff = 0, 30_000
            budgets = []
            calls = 0

            def operation():
                nonlocal calls
                calls += 1
                if calls == 1:
                    if wants_write:
                        raise ssl.SSLWantWriteError()
                    raise ssl.SSLWantReadError()
                return head

            def readiness(rd, wr, _, timeout):
                nonlocal tick
                assert (rd, wr) == (([], [reader]) if wants_write else ([reader], []))
                assert calls == 1
                budgets.append(round(timeout * 1_000_000))
                if wants_write:
                    tick = cutoff
                    return [], wr, []
                tick += 5_000
                if len(budgets) == 1:
                    return [], [reader], []
                if len(budgets) == 2:
                    raise InterruptedError()
                return rd, [], []

            with patch.object(time, "monotonic_ns", lambda: tick), patch.object(select, "select", readiness):
                if wants_write:
                    expect_cutoff(lambda: io_before(reader, operation, cutoff))
                    assert calls == 1 and budgets == [30]
                else:
                    assert io_before(reader, operation, cutoff) == head
                    assert calls == 2 and budgets == [30, 25, 20]

        tick = 0
        cutoff = 10
        pieces = iter((head[:-1], head[-1:]))

        def late_head():
            nonlocal tick
            part = next(pieces)
            if part == head[-1:]:
                tick = cutoff
            return part

        with patch.object(time, "monotonic_ns", lambda: tick):
            expect_cutoff(lambda: read_head_before(late_head, cutoff))


def collect_stall_close(raw, tls, incoming, cutoff):
    pending = bytearray()
    terminal = False
    while True:
        remaining(cutoff)
        if not terminal:
            try:
                data = tls.read(1)
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError as error:
                remaining(cutoff)
                if (error.library, error.reason) != ("SSL", "TLSV1_ALERT_INTERNAL_ERROR"):
                    raise
                terminal = True
            else:
                remaining(cutoff)
                if data:
                    raise AssertionError("application data after response")
                terminal = True
            if terminal and (pending or incoming.pending):
                raise AssertionError("surplus after terminal TLS event")
        try:
            part = io_before(raw, lambda: raw.recv(16384), cutoff)
        except ConnectionResetError:
            remaining(cutoff)
            return
        if not part:
            return
        if terminal:
            raise AssertionError("raw bytes after terminal TLS event")
        pending.extend(part)
        while pending:
            remaining(cutoff)
            if pending[:min(len(pending), 3)] != b"\x17\x03\x03"[:min(len(pending), 3)]:
                raise AssertionError("invalid TLS record prefix")
            if len(pending) >= 4 and pending[3] > 65:
                raise AssertionError("invalid TLS record length prefix")
            if len(pending) < 5:
                break
            size = int.from_bytes(pending[3:5], "big")
            if not 17 <= size <= 16640:
                raise AssertionError("invalid TLS record length")
            if len(pending) < size + 5:
                break
            incoming.write(pending[:size + 5])
            remaining(cutoff)
            del pending[:size + 5]
            try:
                data = tls.read(1)
            except ssl.SSLWantReadError as error:
                raise AssertionError("unexpected complete TLS record") from error
            except ssl.SSLError as error:
                if (error.library, error.reason) != ("SSL", "TLSV1_ALERT_INTERNAL_ERROR"):
                    raise
            else:
                if data:
                    raise AssertionError("application data after response")
            remaining(cutoff)
            terminal = True
            if pending or incoming.pending:
                raise AssertionError("surplus after terminal TLS event")
            break


def test_stall_observer():
    class Probe:
        def __init__(self, incoming, alert=False):
            self.incoming = incoming
            self.alert = alert
            self.records = 0

        def read(self, count):
            if not self.incoming.pending:
                raise ssl.SSLWantReadError()
            self.records += 1
            self.incoming.read()
            if not self.alert:
                raise ssl.SSLWantReadError()
            error = ssl.SSLError()
            error.library = "SSL"
            error.reason = "TLSV1_ALERT_INTERNAL_ERROR" if self.alert is True else self.alert
            raise error

    def exercise(record, expected, *, alert=False, keep_open=False, records=0):
        left, right = socket.socketpair()
        with left, right:
            right.setblocking(False)
            left.sendall(record)
            if not keep_open:
                left.shutdown(socket.SHUT_WR)
            incoming = ssl.MemoryBIO()
            probe = Probe(incoming, alert)
            cutoff = time.monotonic_ns() + (20_000_000 if keep_open else 1_000_000_000)
            try:
                collect_stall_close(right, probe, incoming, cutoff)
            except (AssertionError, ssl.SSLError) as error:
                if expected is None or expected not in str(error):
                    raise
            else:
                if expected is not None:
                    raise AssertionError(f"observer accepted a failing case: {expected}")
            if probe.records != records:
                raise AssertionError(f"expected {records} complete records, got {probe.records}")

    record = b"\x17\x03\x03\x00\x13" + bytes(19)
    for cutoff in (2, 5, 23):
        exercise(record[:cutoff], None)
        exercise(record[:cutoff], "cutoff expired", keep_open=True)
    exercise(b"\x16", "invalid TLS record prefix")
    exercise(b"\x17\x03\x03\x00\x10", "invalid TLS record length")
    exercise(record, "unexpected complete TLS record", records=1)
    exercise(record, None, alert=True, records=1)
    exercise(record, "", alert="TLSV1_ALERT_BAD_RECORD_MAC", records=1)
    class FailedClient:
        def wait(self, timeout):
            return 1
    try:
        finish_client(FailedClient(), "stall", time.monotonic_ns() + 1_000_000_000)
    except AssertionError as error:
        assert "TLS probe failed" in str(error)
    else:
        raise AssertionError("accepted failed client after peer closure")
    exercise(record, "cutoff expired", alert=True, keep_open=True, records=1)
    exercise(record + b"x", "surplus after terminal TLS event", alert=True, records=1)


    class ScriptedTransport:
        def __init__(self, pieces, result, late):
            self.parts = iter(pieces)
            self.result = result
            self.late = late
            self.tick = 0
            self.calls = 0

        def recv(self, _):
            self.calls += 1
            data = next(self.parts, None)
            if data is not None:
                return data
            if self.late:
                self.tick = 10
            if isinstance(self.result, Exception):
                raise self.result
            return self.result

    for offset in (2, 5, 23):
        for grouping in (1, offset):
            pieces = [record[i:min(i + grouping, offset)] for i in range(0, offset, grouping)]
            for result in (b"", ConnectionResetError()):
                for late in (False, True):
                    raw = ScriptedTransport(pieces, result, late)
                    incoming = ssl.MemoryBIO()
                    probe = Probe(incoming)
                    with patch("time.monotonic_ns", side_effect=lambda: raw.tick):
                        if late:
                            expect_cutoff(lambda: collect_stall_close(raw, probe, incoming, 10))
                        else:
                            collect_stall_close(raw, probe, incoming, 10)
                    assert raw.calls == len(pieces) + 1
                    assert probe.records == 0 and incoming.pending == 0

    raw = ScriptedTransport([record, b"x"], b"", False)
    incoming = ssl.MemoryBIO()
    probe = Probe(incoming, alert=True)
    with patch("time.monotonic_ns", side_effect=lambda: raw.tick):
        try:
            collect_stall_close(raw, probe, incoming, 10)
        except AssertionError as error:
            assert str(error) == "raw bytes after terminal TLS event"
        else:
            raise AssertionError("observer accepted bytes after a terminal TLS event")
    assert raw.calls == 2 and probe.records == 1


def stalled_trailer(raw, context, cutoff):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_side=True)

    def flush():
        while outgoing.pending:
            remaining(cutoff)
            send_before(raw, raw.send, outgoing.read(), cutoff)

    def pump(operation):
        while True:
            remaining(cutoff)
            try:
                result = operation()
            except ssl.SSLWantReadError:
                flush()
                data = io_before(raw, lambda: raw.recv(16384), cutoff)
                if not data:
                    raise AssertionError("EOF before TLS request")
                incoming.write(data)
            except ssl.SSLWantWriteError:
                if not outgoing.pending:
                    raise AssertionError("TLS pump cannot progress")
                flush()
            else:
                remaining(cutoff)
                flush()
                return result

    pump(tls.do_handshake)
    data = read_head_before(lambda: pump(lambda: tls.read(4096)), cutoff)
    check_get(data)
    pending = memoryview(TRAILER_CUT)
    while pending:
        count = pump(lambda: tls.write(pending))
        if count <= 0:
            raise AssertionError("TLS response write made no progress")
        pending = pending[count:]
    collect_stall_close(raw, tls, incoming, cutoff)


def require_raw_eof(transport, cutoff):
    if transport.getblocking():
        raise AssertionError("unwrap returned a blocking transport")
    if io_before(transport, lambda: transport.recv(1), cutoff) != b"":
        raise AssertionError("expected raw EOF after reciprocal close_notify")


def reciprocal_close(conn, cutoff):
    with io_before(conn, conn.unwrap, cutoff) as transport:
        require_raw_eof(transport, cutoff)


def test_reciprocal_close(directory):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(directory / "loopback.pem", directory / "loopback.key")
    client = ssl.create_default_context(cafile=directory / "root.pem")
    client.minimum_version = ssl.TLSVersion.TLSv1_3
    head = b"GET / HTTP/1.1\r\n\r\n"

    for stop_at in ("unwrap", "raw-eof", "complete"):
        left, right = socket.socketpair()
        with left, right, ThreadPoolExecutor(max_workers=1) as worker:
            left.setblocking(False)
            right.setblocking(False)
            with server.wrap_socket(left, server_side=True, do_handshake_on_connect=False) as conn, \
                 client.wrap_socket(right, server_hostname="127.0.0.1", do_handshake_on_connect=False) as peer:
                cutoff = time.monotonic_ns() + 2_000_000_000

                def request():
                    io_before(peer, peer.do_handshake, cutoff)
                    send_before(peer, peer.send, head, cutoff)

                sent = worker.submit(request)
                io_before(conn, conn.do_handshake, cutoff)
                assert read_head_before(lambda: io_before(conn, lambda: conn.recv(4096), cutoff), cutoff) == head
                sent.result()
                cutoff = time.monotonic_ns() + (500_000_000 if stop_at == "complete" else 100_000_000)
                if stop_at == "unwrap":
                    expect_cutoff(lambda: io_before(conn, conn.unwrap, cutoff))
                    assert conn.fileno() >= 0 and peer.fileno() >= 0
                    continue

                def close_peer():
                    transport = io_before(peer, peer.unwrap, cutoff)
                    try:
                        if stop_at == "complete":
                            io_before(transport, lambda: transport.shutdown(socket.SHUT_WR), cutoff)
                    except BaseException:
                        transport.close()
                        raise
                    return transport

                closing = worker.submit(close_peer)
                try:
                    if stop_at == "raw-eof":
                        with io_before(conn, conn.unwrap, cutoff) as transport:
                            client_raw = closing.result()
                            expect_cutoff(lambda: require_raw_eof(transport, cutoff))
                            assert transport.fileno() >= 0 and client_raw.fileno() >= 0
                    else:
                        reciprocal_close(conn, cutoff)
                finally:
                    with closing.result() as transport:
                        assert transport.fileno() >= 0


def trailer_case(directory, mode):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(directory / "loopback.pem", directory / "loopback.key")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.setblocking(False)
        cutoff = time.monotonic_ns() + 5_000_000_000
        client = start_client(listener, directory, mode)
        try:
            raw, _ = io_before(listener, listener.accept, cutoff)
            with raw:
                raw.setblocking(False)
                remaining(cutoff)
                if mode.startswith("trailer-stall"):
                    stalled_trailer(raw, context, cutoff)
                else:
                    with io_before(raw, lambda: context.wrap_socket(
                        raw, server_side=True, do_handshake_on_connect=False,
                        suppress_ragged_eofs=False,
                    ), cutoff) as conn:
                        io_before(conn, conn.do_handshake, cutoff)
                        data = read_head_before(
                            lambda: io_before(conn, lambda: conn.recv(4096), cutoff), cutoff)
                        check_get(data)
                        send_before(conn, conn.send, TRAILER_CUT, cutoff)
                        reciprocal_close(conn, cutoff)
            finish_client(client, mode, cutoff)
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()


def exercise(directory, mode):
    if mode in ("garbage", "reset", "eof", "stall"):
        raw_case(directory, mode)
    elif mode == "trailer-close" or mode.startswith("trailer-stall"):
        trailer_case(directory, mode)
    else:
        tls_case(directory, mode)


if __name__ == "__main__":
    test_readiness_and_head_cutoff()
    test_stall_observer()
    root = subprocess.check_output(["python", "-B", "scripts/odin_paths.py"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="run.", dir=root) as tmp:
        os.environ.update(TMPDIR=tmp, TMP=tmp, TEMP=tmp)
        directory = Path(tmp)
        issue(directory, "root", None)
        issue(directory, "loopback", "127.0.0.1")
        issue(directory, "other", "127.0.0.2")
        test_reciprocal_close(directory)
        for mode in ("untrusted", "wrong-host", "trusted", "patch-stream", "garbage", "reset", "eof", "stall", "truncated", "body-stall", "trailer-close", "trailer-stall", "trailer-stall-kernel", "trailer-stall-guard"):
            exercise(directory, mode)
        print("tls fixture: all cases passed")
