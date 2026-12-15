"""Require the production replay test to reject one changed observable at a time."""
import json
from pathlib import Path
import subprocess
import tempfile


def check(binary, directory, trace, label, *, valid=True):
    target = directory / ".raven/http/trace-0.itf.json"
    target.write_text(json.dumps(trace))
    proc = subprocess.run(
        [binary], cwd=directory, capture_output=True, text=True, timeout=15
    )
    report = proc.stdout + proc.stderr
    if valid:
        ok = proc.returncode == 0 and "Finished 1 test " in report
    else:
        ok = proc.returncode == 1 and "diverged" in report
    if not ok:
        raise RuntimeError(f"unexpected replay result for {label}: {proc.returncode}\n{report}")


def mutate(value):
    if isinstance(value, bool):
        return not value
    if isinstance(value, dict) and "#bigint" in value:
        return {"#bigint": str(int(value["#bigint"]) + 1)}
    if isinstance(value, dict) and "tag" in value:
        return {**value, "tag": "Init" if value["tag"] != "Init" else "Failed"}
    raise ValueError(f"unhandled observable {value!r}")


def run():
    binary = Path(".raven/itf-guard").resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=".raven", prefix="mutations.") as work:
        directory = Path(work)
        (directory / ".raven/http").mkdir(parents=True)
        names = ("fixedStop", "chunkStop", "chunkSuccess", "oversized", "fixedOversized", "noBody")
        subprocess.run([
            "quint", "test", "tests/replay/streams.qnt", "--match", "Test$",
            "--seed=12345", "--backend=typescript", "--out-itf", str(directory / "{test}.itf.json"),
        ], check=True, timeout=90)
        for name in names:
            trace = json.loads((directory / f"{name}Test.itf.json").read_text())
            check(binary, directory, trace, name)
        print(f"replayed {len(names)} directed Quint traces through Odin")
        trace = json.loads((directory / "chunkStopTest.itf.json").read_text())
        state = trace["states"][-1]["s"]
        for key, value in state.items():
            state[key] = mutate(value)
            check(binary, directory, trace, key, valid=False)
            state[key] = value
        print(f"replay rejected {len(state)} modified observables")


if __name__ == "__main__":
    run()
