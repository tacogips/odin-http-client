"""Instrument the prepared close path only in a disposable package copy."""
from pathlib import Path
import subprocess
import shutil
from tempfile import TemporaryDirectory


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise AssertionError(f"prepared TLS close probe cannot locate {old!r}")
    return source.replace(old, new)


with TemporaryDirectory(dir=".raven", prefix="tls-close.") as directory:
    work = Path(directory)
    tls = work / ".raven/tls"
    shutil.copytree(".raven/tls", tls)
    api = tls / "api.odin"
    text = replace_once(api.read_text(), "\t_state: Socket_State,", "\t_state: Socket_State,\n\tclose_probe: ^Close_Probe,")
    text = replace_once(text, "net.shutdown(socket.fd, .Both)", "test_shutdown(socket)")
    text = replace_once(text, "\tdestroy_workers(socket)\n\tnet.close(socket.fd)",
                        "\tdestroy_workers(socket)\n\ttest_raw_close(socket)")
    api.write_text(text)
    shutil.copyfile("tests/tls/close/workers.odin", tls / "transport_close_test.odin")
    executable = (work / "probe").resolve()
    subprocess.run(["odin", "build", str(tls), "-vet", f"-out:{executable}"],
                   check=True, timeout=60)
    subprocess.run([executable], check=True, timeout=2)
    print("prepared TLS close joined both workers before descriptor release in blocked, writable and already-shutdown cases")
    http = work / "odin/http"
    http.mkdir(parents=True)
    for source in Path("odin/http").glob("*.odin"):
        if not source.name.endswith("_test.odin"):
            shutil.copyfile(source, http / source.name)
    shutil.copyfile("tests/tls/close/outcome.odin", http / "close_outcome_test.odin")
    subprocess.run(["odin", "test", str(http), "-vet",
                    "-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true",
                    f"-out:{work / 'http-close'}"], check=True, timeout=15)
