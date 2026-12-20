"""Generate the approved verdict schedules and replay them through the native peer."""
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

CASES = {
    "exhaustedWire", "headFirstByteOnly", "headHold", "headOnePacedByte",
    "headPaced", "headRetrySuccess", "lateBrokenPipe", "lateEOF", "lateHeadHold", "latePacedByte",
    "lateUploadHold", "optionalReset", "pacingCutoffEquality", "shortPacingWake",
    "trailerAOnly", "trailerOnePacedByte", "trailerPaced", "trailerRetrySuccess", "trailerZeroOnly",
    "uploadHold", "wrongHeadPhase", "wrongUploadPhase",
}
NAMES = {case + "Test.itf.json" for case in CASES}
MODEL = "tests/replay/fixture_verdict.qnt"
TEST = "http.test_fixture_verdict_itf"
SEED = "12345"


def run(command, env=None, failure_contains=(), *, cases=CASES, label="fixture"):
    proc = subprocess.run(command, env=env, timeout=90, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(proc.stdout, end="", flush=True)
    if failure_contains:
        if proc.returncode <= 0 or any(s not in proc.stdout for s in failure_contains):
            raise AssertionError(f"native mutation was not rejected as expected: {failure_contains}")
    else:
        proc.check_returncode()
        if env is not None:
            prefix = f"{label} replay complete "
            names = [line.removeprefix(prefix) for line in proc.stdout.splitlines() if line.startswith(prefix)]
            if len(names) != len(cases) or set(names) != {case + "Test" for case in cases}:
                raise AssertionError(f"native {label} inventory did not complete")


def main():
    print(f"fixture verdict seed {SEED}", flush=True)
    with TemporaryDirectory(dir=".raven", prefix="fixture-verdict.") as tmp:
        run_dir = Path(tmp).resolve()
        env = dict(os.environ, HTTP_FIXTURE_ITF_DIR=str(run_dir), ODIN_TEST_NAMES=TEST)
        executable = run_dir / "fixture-verdict-native"
        try:
            run([".raven/raven", "quint", "check", MODEL])
            run(["quint", "test", MODEL, "--backend=rust", "--match", "Test$",
                 f"--seed={SEED}", f"--out-itf={run_dir}/{{test}}.itf.json"])
            actual = {p.name for p in run_dir.glob("*.itf.json")}
            if actual != NAMES:
                raise AssertionError(f"fixture ITF inventory mismatch: {sorted(actual ^ NAMES)}")
            run(["odin", "test", "odin/http", "-vet", "-keep-executable",
                 "-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true", "-define:HTTP_FIXTURE_ITF=true",
                 f"-define:ODIN_TEST_NAMES={TEST}", f"-out:{executable}"], env)
            short = run_dir / "shortPacingWakeTest.itf.json"
            original = short.read_bytes()
            try:
                short.unlink()
                run([str(executable)], env, ("cannot read shortPacingWakeTest.itf.json",))
                mutant = json.loads(original)
                mutant["states"][2]["p"]["writePolls"] = {"#bigint": "1"}
                short.write_text(json.dumps(mutant))
                run([str(executable)], env, ("shortPacingWakeTest.itf.json row 2 writePolls",))
            finally:
                short.write_bytes(original)
            head = run_dir / "headPacedTest.itf.json"
            original = head.read_bytes()
            try:
                mutant = json.loads(original)
                mutant["states"] = mutant["states"][:14]
                head.write_text(json.dumps(mutant))
                run([str(executable)], env, ("headPacedTest.itf.json incomplete schedule",
                                             "missing closureRecv at row 14"))
            finally:
                head.write_bytes(original)
            run([str(executable)], env)
        except BaseException:
            retained = Path(".raven", run_dir.name + ".failed")
            retained.mkdir()
            for trace in run_dir.glob("*.itf.json"):
                shutil.copyfile(trace, retained / trace.name)
            print(f"fixture traces retained in {retained}", flush=True)
            raise


if __name__ == "__main__":
    main()
