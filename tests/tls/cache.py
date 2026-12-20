"""Exercise a cold, read-only warm and changed TLS cache without touching the real one."""
from pathlib import Path
import runpy
import shutil
from subprocess import check_output
from tempfile import TemporaryDirectory
from unittest.mock import patch

with TemporaryDirectory(dir=".raven") as work:
    root = Path(work)
    script = root / "scripts/prepare_tls.py"
    script.parent.mkdir()
    shutil.copyfile("scripts/prepare_tls.py", script)
    runpy.run_path(str(script))
    target = root / ".raven/tls"
    expected = {name: (target / name).read_bytes() for name in ("tls_buffer.odin", "api.odin")}
    assert b"Unexpected_EOF" in expected["tls_buffer.odin"]
    assert b"Short_Write" in expected["tls_buffer.odin"]
    assert b"net.shutdown(socket.fd, .Both)" in expected["api.odin"]
    with patch("tempfile.TemporaryDirectory", side_effect=AssertionError("warm staging")), \
         patch("pathlib.Path.mkdir", side_effect=AssertionError("warm mkdir")), \
         patch("pathlib.Path.write_bytes", side_effect=AssertionError("warm write")):
        runpy.run_path(str(script))
    for name, data in expected.items():
        (target / name).write_bytes(b"old")
        runpy.run_path(str(script))
        assert (target / name).read_bytes() == data
    toolchain = Path(check_output(["odin", "root"], text=True).strip())
    source = root / "core/crypto/tls"
    source.mkdir(parents=True)
    shutil.copyfile(toolchain / "core/crypto/tls/tls_buffer.odin", source / "tls_buffer.odin")
    api = (toolchain / "core/crypto/tls/api.odin").read_text()
    (source / "api.odin").write_text(api.replace("yeet the socket.", "close the descriptor.", 1))
    with patch("subprocess.check_output", return_value=str(root)):
        try:
            runpy.run_path(str(script))
        except SystemExit as error:
            assert str(error) == "Review the Odin core TLS close sequence before building"
        else:
            raise AssertionError("preparation accepted drift in the pinned close sequence")
    assert all((target / name).read_bytes() == data for name, data in expected.items())
