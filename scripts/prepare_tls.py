"""Prepare the pinned Odin core TLS package with checked zero-progress I/O.

Run from any directory. Leave the shared toolchain untouched. Fail closed
on changes to either loop so the patch is reviewed on a toolchain upgrade.
"""
from pathlib import Path
import subprocess
import sys
from subprocess import check_output
from tempfile import TemporaryDirectory

checkout = Path(__file__).resolve().parents[1]
# Establish Raven placement before any .raven access, for direct callers too.
resolver = checkout / "vendor/raven/cli/build_paths.py"
try:
    placed = subprocess.run(
        [sys.executable, "-IB", str(resolver), "--project", str(checkout)],
        stdin=subprocess.DEVNULL, check=False)
except OSError as error:
    raise SystemExit(f"Raven output setup unavailable: {error}")
if placed.returncode:
    raise SystemExit(placed.returncode)

source = Path(check_output(["odin", "root"], text=True).strip()) / "core/crypto/tls"
target = checkout / ".raven/tls"
files = {p.name: p.read_bytes() for p in source.glob("*.odin")}
buffer = files["tls_buffer.odin"].decode()
for op, args, err in [
    ("recv", "buf.b[buf.off+i:buf.off+n]", "Unexpected_EOF"),
    ("send", "b[i:]", "Short_Write"),
]:
    call = f"net.{op}_tcp(sock, {args}) or_return"
    line = f"\t\ti += {call}\n"
    if buffer.count(line) != 1:
        raise SystemExit(f"Review the Odin core TLS {op} loop before building")
    buffer = buffer.replace(line, f"""\t\tcount := {call}
\t\tif count == 0 {{return io.Error.{err}}}
\t\ti += count
""")
files["tls_buffer.odin"] = buffer.encode()
api = files["api.odin"].decode()
entry = "close :: proc(socket: ^Socket, max_close_wait := 100 * time.Millisecond) {\n"
wait = "\tok := sync.wait_with_timeout(&socket._state.done, max_close_wait)\n"
if api.count(entry) != 1 or api.count(wait) != 1:
    raise SystemExit("Review the Odin core TLS close grace period before building")
api = api.replace(entry, entry + "\tclose_started := time.tick_now()\n")
api = api.replace(wait, """\t ok := false
\tfor {
\t\tok = true
\t\tfor worker in socket._state.workers {
\t\t\tif worker != nil && !thread.is_done(worker) {ok = false}
\t\t}
\t\tif ok {break}
\t\tremaining := max_close_wait - time.tick_since(close_started)
\t\tif remaining <= 0 {break}
\t\ttime.sleep(min(remaining, time.Millisecond))
\t}
""")
old = """\t// Well, we waited, yeet the socket.
\tnet.close(socket.fd)

\tif !ok {
\t\t// The threads did not terminate when we closed the channels,
\t\t// so they must have been blocked on send/recv.  Now that the
\t\t// socket got yeeted off to Narnia to chill with the Lion,
\t\t// we can wait, because the threads will error out.
\t\tsync.wait(&socket._state.done)
\t}
"""
new = """\tif !ok {
\t\t// Interrupt I/O while retaining ownership until both workers exit.
\t\tnet.shutdown(socket.fd, .Both)
\t\tsync.wait(&socket._state.done)
\t}
\tdestroy_workers(socket)
\tnet.close(socket.fd)
"""
if api.count(old + "\tdestroy_workers(socket)\n") != 1:
    raise SystemExit("Review the Odin core TLS close sequence before building")
api = api.replace(old + "\tdestroy_workers(socket)\n", new)
files["api.odin"] = api.encode()
# A warmed checkout can be consumed by a read-only verification worker.
# Compare the patched bytes on every run, including toolchain upgrades.
changes = {}
for name, data in files.items():
    dest = target / name
    if not dest.is_file() or dest.read_bytes() != data:
        changes[name] = data
if changes:
    target.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=target.parent) as tmp:
        for name, data in changes.items():
            staged = Path(tmp) / name
            staged.write_bytes(data)
            staged.replace(target / name)
