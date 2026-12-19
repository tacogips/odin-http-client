"""Exercise a cold, read-only warm and changed TLS cache without touching the real one."""
from pathlib import Path
import runpy
import shutil
from tempfile import TemporaryDirectory
from unittest.mock import patch

with TemporaryDirectory(dir=".raven") as work:
    root = Path(work)
    script = root / "scripts/prepare_tls.py"
    script.parent.mkdir()
    shutil.copyfile("scripts/prepare_tls.py", script)
    runpy.run_path(str(script))
    target = root / ".raven/tls/tls_buffer.odin"
    expected = target.read_bytes()
    assert b"Unexpected_EOF" in expected and b"Short_Write" in expected
    with patch("tempfile.TemporaryDirectory", side_effect=AssertionError("warm staging")), \
         patch("pathlib.Path.mkdir", side_effect=AssertionError("warm mkdir")), \
         patch("pathlib.Path.write_bytes", side_effect=AssertionError("warm write")):
        runpy.run_path(str(script))
    target.write_bytes(b"old")
    runpy.run_path(str(script))
    assert target.read_bytes() == expected
