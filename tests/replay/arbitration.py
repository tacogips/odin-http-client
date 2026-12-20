"""Run directed native deadline arbitration replay and its negative controls."""
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from fixture_verdict import run

CASES = {
    "renewalWins", "dueThenRenewal", "claimWins", "claimBeforeObservation",
    "equalArm", "timelyAdmission", "equalityAdmission", "plainEquality",
    "plainLate", "tlsEquality", "tlsLate", "plainTimely", "tlsTimely",
    "staleConnectClaim", "postArmClaim",
}
MODEL = "tests/replay/arbitration.qnt"
TEST = "http.test_deadline_arbitration_itf"
SEED = "12345"


def main():
    print(f"deadline arbitration seed {SEED}", flush=True)
    with TemporaryDirectory(dir=".raven", prefix="arbitration.") as tmp:
        run_dir = Path(tmp).resolve()
        env = dict(os.environ, HTTP_ARBITRATION_ITF_DIR=str(run_dir), ODIN_TEST_NAMES=TEST)
        executable = run_dir / "arbitration-native"
        native = dict(env=env, cases=CASES, label="arbitration")
        try:
            run([".raven/raven", "quint", "check", MODEL])
            run(["quint", "test", MODEL, "--backend=rust", "--match", "Test$",
                 f"--seed={SEED}", f"--out-itf={run_dir}/{{test}}.itf.json"])
            run(["quint", "run", MODEL, "--backend=rust", "--invariant=safe",
                 "--max-samples=1000", "--max-steps=40", f"--seed={SEED}"])
            expected = {case + "Test.itf.json" for case in CASES}
            actual = {p.name for p in run_dir.glob("*.itf.json")}
            if actual != expected:
                raise AssertionError(f"arbitration ITF inventory mismatch: {sorted(actual ^ expected)}")
            run(["odin", "test", "odin/http", "-vet", "-keep-executable",
                 "-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true", "-define:HTTP_ARBITRATION_ITF=true",
                 f"-define:ODIN_TEST_NAMES={TEST}", f"-out:{executable}"], **native)
            path = run_dir / "claimBeforeObservationTest.itf.json"
            original = path.read_bytes()
            try:
                path.unlink()
                run([str(executable)], env, ("cannot read claimBeforeObservationTest.itf.json",))
                mutant = json.loads(original)
                row = next(i for i, s in enumerate(mutant["states"]) if s["g"]["op"] == "observeClaim")
                mutant["states"][row]["g"]["admitted"] = True
                path.write_text(json.dumps(mutant))
                run([str(executable)], env, (f"claimBeforeObservationTest.itf.json row {row} admitted",))
            finally:
                path.write_bytes(original)
            run([str(executable)], **native)
        except BaseException:
            retained = Path(".raven", run_dir.name + ".failed")
            retained.mkdir()
            for trace in run_dir.glob("*.itf.json"):
                shutil.copyfile(trace, retained / trace.name)
            print(f"arbitration traces retained in {retained}", flush=True)
            raise


if __name__ == "__main__":
    main()
