"""Compile the public guide and run only its in-memory exchange."""
from pathlib import Path
import re
import subprocess
import tempfile

source = Path("USAGE.md").read_text()
blocks = re.findall(r'^```odin\n(.*?)^```$', source, re.M | re.S)
if len(blocks) != 6:
    raise RuntimeError("review the example list after updating USAGE.md")
with tempfile.TemporaryDirectory(dir=".raven", prefix="usage.") as work:
    path = Path(work)
    main = "package main\n" + "\n".join(blocks) + "\nmain :: proc() { test_it() }\n"
    (path / "main.odin").write_text(main.replace('"../odin/http"', '"../../odin/http"'))
    subprocess.run(["odin", "run", work, "-vet", f"-out:{work}/example"], check=True)
