"""Exercise direct TLS preparation: Raven placement, cold, read-only warm and changed caches.

Every fixture has its own checkout, external build root, caller directory, HOME,
XDG config and TMPDIR under private storage, so the real checkout, HOME and
build root are never touched.
"""
from pathlib import Path
import os
import runpy
import shutil
import subprocess
import sys
from subprocess import check_output
from tempfile import TemporaryDirectory
from unittest.mock import patch

NAMES = ("tls_buffer.odin", "api.odin")
SCRIPT = Path("scripts/prepare_tls.py").resolve()
RESOLVER = Path("vendor/raven/cli/build_paths.py").resolve()
TOOLCHAIN = Path(check_output(["odin", "root"], text=True).strip())


class Fixture:
    def __init__(self, base: Path, name: str, resolver: bool = True):
        self.base = base / name
        self.checkout = self.base / "check out"
        self.build_root = self.base / "build root"
        self.cwd = self.base / "caller"
        self.home = self.base / "home"
        self.xdg = self.base / "xdg"
        self.tmp = self.base / "tmp"
        for path in (self.checkout / "scripts", self.cwd, self.home, self.xdg, self.tmp):
            path.mkdir(parents=True)
        self.script = self.checkout / "scripts/prepare_tls.py"
        shutil.copyfile(SCRIPT, self.script)
        if resolver:
            (self.checkout / "vendor/raven/cli").mkdir(parents=True)
            shutil.copyfile(RESOLVER, self.checkout / "vendor/raven/cli/build_paths.py")

    def env(self, build_root=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("RAVEN_", "XDG_"))}
        env.update(HOME=str(self.home), XDG_CONFIG_HOME=str(self.xdg), TMPDIR=str(self.tmp),
                   TMP=str(self.tmp), TEMP=str(self.tmp),
                   RAVEN_BUILD_ROOT=str(build_root or self.build_root))
        return env

    def popen(self, build_root=None):
        return subprocess.Popen([sys.executable, "-B", str(self.script)], cwd=self.cwd,
                                env=self.env(build_root), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def run(self, build_root=None):
        proc = self.popen(build_root)
        out, err = proc.communicate()
        return proc.returncode, err.decode()

    def target(self, build_root=None):
        # Read-only query to the pinned resolver.
        out = subprocess.run(
            [sys.executable, "-IB", str(self.checkout / "vendor/raven/cli/build_paths.py"),
             "--print-path", "--project", str(self.checkout)],
            env=self.env(build_root), cwd=self.cwd, check=True, capture_output=True, text=True)
        return Path(out.stdout.strip())


def inventory(root: Path):
    """Entries with link text, inode, mtime and bytes; never follows links."""
    seen = {}
    if not os.path.lexists(root):
        return seen
    for path in [root, *sorted(root.rglob("*"))]:
        st = path.lstat()
        key = str(path.relative_to(root))
        if path.is_symlink():
            seen[key] = ("link", os.readlink(path))
        elif path.is_file():
            seen[key] = ("file", st.st_ino, st.st_mtime_ns, path.read_bytes())
        else:
            seen[key] = ("dir", st.st_ino)
    return seen


def listing(path: Path):
    return sorted(p.name for p in path.iterdir()) if path.exists() else None


def check_links(fx: Fixture, target: Path):
    assert target.is_relative_to(fx.build_root.resolve()), (target, fx.build_root)
    for link, dest in ((fx.checkout / ".raven", target),
                       (fx.checkout / "_apalache-out", target / "_apalache-out")):
        assert link.is_symlink() and dest.is_dir() and os.path.samefile(link, dest), link


def read_tls(target: Path):
    return {name: (target / "tls" / name).read_bytes() for name in NAMES}


def untouched(fx: Fixture):
    assert listing(fx.home) == [] and listing(fx.cwd) == [], "home or caller directory modified"


with TemporaryDirectory(dir=".raven") as work:
    base = Path(work).resolve()

    # 1. Cold direct call from an unrelated directory, paths with spaces.
    fx = Fixture(base, "cold")
    code, err = fx.run()
    assert code == 0, err
    target = fx.target()
    check_links(fx, target)
    expected = read_tls(target)
    assert b"Unexpected_EOF" in expected["tls_buffer.odin"]
    assert b"Short_Write" in expected["tls_buffer.odin"]
    assert b"net.shutdown(socket.fd, .Both)" in expected["api.odin"]
    assert not (fx.checkout / ".raven").is_dir() or (fx.checkout / ".raven").is_symlink()
    assert listing(fx.build_root) == [target.name]
    untouched(fx)

    # 2. Warm direct repeat changes nothing.
    before = inventory(target)
    links = {n: os.readlink(fx.checkout / n) for n in (".raven", "_apalache-out")}
    code, err = fx.run()
    assert code == 0, err
    assert inventory(target) == before
    assert links == {n: os.readlink(fx.checkout / n) for n in (".raven", "_apalache-out")}
    untouched(fx)

    # In-process: warm run neither stages, creates directories nor writes.
    script = fx.script
    with patch.dict(os.environ, fx.env()), \
         patch("tempfile.TemporaryDirectory", side_effect=AssertionError("warm staging")), \
         patch("pathlib.Path.mkdir", side_effect=AssertionError("warm mkdir")), \
         patch("pathlib.Path.write_bytes", side_effect=AssertionError("warm write")):
        runpy.run_path(str(script))
    assert inventory(target) == before
    with patch.dict(os.environ, fx.env()):
        for name, data in expected.items():
            (target / "tls" / name).write_bytes(b"old")
            runpy.run_path(str(script))
            assert (target / "tls" / name).read_bytes() == data
        source = base / "core/crypto/tls"
        source.mkdir(parents=True)
        shutil.copyfile(TOOLCHAIN / "core/crypto/tls/tls_buffer.odin", source / "tls_buffer.odin")
        api = (TOOLCHAIN / "core/crypto/tls/api.odin").read_text()
        (source / "api.odin").write_text(api.replace("yeet the socket.", "close the descriptor.", 1))
        # Only the Odin lookup is mocked; the resolver runs for real.
        with patch("subprocess.check_output", return_value=str(base)):
            try:
                runpy.run_path(str(script))
            except SystemExit as error:
                assert str(error) == "Review the Odin core TLS close sequence before building"
            else:
                raise AssertionError("preparation accepted drift in the pinned close sequence")
    assert read_tls(target) == expected

    # 3a. A populated real directory is a conflict, cold (no tls) and warm (stale tls).
    for label, stale in (("real-cold", False), ("real-warm", True)):
        fx = Fixture(base, label)
        local = fx.checkout / ".raven"
        (local / "tls").mkdir(parents=True)
        (local / "sentinel").write_bytes(b"keep")
        if stale:
            (local / "tls/api.odin").write_bytes(b"old")
        snap = inventory(local)
        code, err = fx.run()
        assert code != 0 and err, label
        assert inventory(local) == snap and not local.is_symlink(), label
        assert not os.path.lexists(fx.checkout / "_apalache-out"), label
        assert listing(fx.build_root) is None, label
        untouched(fx)

    # 3b. Stale link after a root change, cold and warm.
    for label, warm in (("stale-cold", False), ("stale-warm", True)):
        fx = Fixture(base, label)
        old_target = base / label / "old root/previous"
        old_target.mkdir(parents=True)
        (old_target / "sentinel").write_bytes(b"keep")
        if warm:
            (old_target / "tls").mkdir()
            (old_target / "tls/api.odin").write_bytes(b"old")
        (fx.checkout / ".raven").symlink_to(old_target, target_is_directory=True)
        snap, links = inventory(old_target), os.readlink(fx.checkout / ".raven")
        code, err = fx.run()
        assert code != 0 and err, label
        assert inventory(old_target) == snap and os.readlink(fx.checkout / ".raven") == links, label
        assert listing(fx.build_root) is None, label
        untouched(fx)

    # 3c. Dangling link.
    fx = Fixture(base, "dangling")
    (fx.checkout / ".raven").symlink_to(base / "dangling/missing", target_is_directory=True)
    code, err = fx.run()
    assert code != 0 and err
    assert os.readlink(fx.checkout / ".raven") == str(base / "dangling/missing")
    assert listing(fx.build_root) is None and not (base / "dangling/missing").exists()
    untouched(fx)

    # 3d. Unavailable resolver, cold and warm (with a stale file that repair would rewrite).
    fx = Fixture(base, "no-resolver-cold", resolver=False)
    code, err = fx.run()
    assert code != 0 and err
    assert not os.path.lexists(fx.checkout / ".raven") and listing(fx.build_root) is None
    untouched(fx)
    fx = Fixture(base, "no-resolver-warm", resolver=False)
    warm = fx.build_root / "warm"
    (warm / "tls").mkdir(parents=True)
    (warm / "tls/api.odin").write_bytes(b"old")
    (fx.checkout / ".raven").symlink_to(warm, target_is_directory=True)
    snap = inventory(warm)
    code, err = fx.run()
    assert code != 0 and err
    assert inventory(warm) == snap
    untouched(fx)

    # 3e. A resolver that starts but exits nonzero stops preparation with its status.
    fx = Fixture(base, "bad-resolver")
    (fx.checkout / "vendor/raven/cli/build_paths.py").write_text("raise SystemExit(7)\n")
    warm = fx.build_root / "warm"
    (warm / "tls").mkdir(parents=True)
    (warm / "tls/api.odin").write_bytes(b"old")
    (fx.checkout / ".raven").symlink_to(warm, target_is_directory=True)
    snap = inventory(warm)
    code, err = fx.run()
    assert code == 7, (code, err)
    assert inventory(warm) == snap and os.readlink(fx.checkout / ".raven") == str(warm)
    assert not os.path.lexists(fx.checkout / "_apalache-out")
    untouched(fx)

    # 4. Two concurrent direct callers match a single preparation.
    fx = Fixture(base, "concurrent")
    procs = [fx.popen(), fx.popen()]
    results = [(p.wait(), p.stderr.read().decode()) for p in procs]
    assert all(code == 0 for code, _ in results), results
    target = fx.target()
    check_links(fx, target)
    assert read_tls(target) == expected
    assert listing(fx.build_root) == [target.name]
    untouched(fx)
