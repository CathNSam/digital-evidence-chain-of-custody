"""
Smoke tests for the --from-record / EVD_PIN non-interactive intake workflow.

These tests drive evidence_logger.py end-to-end as a subprocess (rather than
importing it) because the workflow's whole purpose is to verify the CLI can
run without an attached TTY. Importing the module would bypass the very
code path we want to test.

Each test exits 1 on failure (with a clear message). Tests are sequenced —
later ones reuse the PIN + key material set up in earlier ones.

Run from the project root:  python3 tests/test_from_record.py
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
SAMPLE_INTAKE = PROJECT_ROOT / "intake" / "audio.wav"
PASSPHRASE = "TestPass-12345678!"
PIN        = "TestPin99!"


def _strip_color(text: str) -> str:
    """Remove ANSI escape codes so assertions can look at the plain text."""
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def _run(workdir: Path, args: list[str], *,
         extra_env: dict = None, input_text: str = "",
         timeout: int = 120) -> subprocess.CompletedProcess:
    """
    Run the copy of evidence_logger.py inside `workdir`. Critically, we run
    the COPY (not the source-tree original) because the logger derives its
    BASE_DIR from ``Path(__file__).resolve().parent`` — so running the
    workdir copy makes its registry, audit log, and keys land inside
    `workdir`. Anything else would leak state across test invocations.
    """
    env = os.environ.copy()
    env["EVD_KEY_PASSPHRASE"] = PASSPHRASE
    env["PYTHONPATH"] = str(workdir) + os.pathsep + env.get("PYTHONPATH", "")
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(workdir / "evidence_logger.py"), *args],
        cwd=str(workdir),
        input=input_text,
        capture_output=True, text=True, env=env, timeout=timeout,
    )


def _make_workdir() -> Path:
    """Build an isolated copy of the project so tests don't pollute the source."""
    work = Path(tempfile.mkdtemp(prefix="evd-from-record-"))
    for name in ("evidence_logger.py", "pdf", "core", "intake"):
        src = PROJECT_ROOT / name
        dst = work / name
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            shutil.copy2(src, dst)
    return work


def _setup_pin(work: Path):
    """Establish the PIN by piping it through setup-pin once."""
    p = _run(work, ["setup-pin"], input_text=f"{PIN}\n{PIN}\n", timeout=30)
    out = _strip_color(p.stdout)
    if p.returncode != 0 or "PIN set successfully" not in out:
        print(f"setup-pin failed (rc={p.returncode}):\n{out}")
        sys.exit(1)


def test_1_happy_path(work: Path):
    """Full intake → signed PDF, driven entirely by spec + env vars."""
    spec = work / "spec.json"
    spec.write_text(json.dumps({
        "case_info":    {"case_number":"2026-TEST", "case_name":"From-Record Test",
                         "court_agency":"Test Court", "jurisdiction":"Test State",
                         "classification":"UNCLASSIFIED"},
        "investigator": {"name":"Det. Test", "badge_id":"BADGE-TEST",
                         "rank_title":"Tester", "agency":"Test Lab",
                         "email":"test@example.com", "phone":""},
        "collection":   {"collection_location":"Test Site",
                         "collection_method":"Direct",
                         "device_make_model":"Test Device",
                         "device_serial":"SN-TEST", "notes":"smoke test"},
    }))
    p = _run(work, ["intake", "--from-record", str(spec)],
             extra_env={"EVD_PIN": PIN, "EVD_TSA_CONFIRM_SIMULATED": "1"},
             timeout=180)
    out = _strip_color(p.stdout)
    assert p.returncode == 0, f"intake failed rc={p.returncode}:\n{out[-2000:]}"
    # Success summary renders as a Rich table ("Evidence Successfully Logged")
    # when rich is installed, or a plain "── EVIDENCE LOGGED ──" banner when it
    # is not. Accept either so the test doesn't depend on rich being absent.
    assert ("EVIDENCE LOGGED" in out) or ("Evidence Successfully Logged" in out), \
        f"no success banner (neither Rich table nor plain banner found):\n{out[-1500:]}"
    logs = list((work / "evidence_logs").glob("*.json"))
    assert len(logs) == 1, f"expected 1 log, found {len(logs)}"
    rec = json.loads(logs[0].read_text())
    assert rec["case_info"]["case_number"]      == "2026-TEST",        rec["case_info"]
    assert rec["investigator"]["name"]          == "Det. Test",         rec["investigator"]
    assert rec["investigator"]["email"]         == "test@example.com",  rec["investigator"]
    assert rec["collection"]["collection_location"] == "Test Site",     rec["collection"]
    assert rec["collection"]["collection_method"]   == "Direct",        rec["collection"]
    print("[ok] happy path — spec values landed in JSON record")


def test_2_missing_file(work: Path):
    p = _run(work, ["intake", "--from-record", "/tmp/does-not-exist-xyz.json"],
             extra_env={"EVD_PIN": PIN, "EVD_TSA_CONFIRM_SIMULATED": "1"},
             timeout=15)
    out = _strip_color(p.stdout)
    assert "ERROR: --from-record file not found" in out, out[-500:]
    print("[ok] missing spec file → ERROR")


def test_3_not_json(work: Path):
    bad = work / "bad.txt"
    bad.write_text("this is not json")
    p = _run(work, ["intake", "--from-record", str(bad)],
             extra_env={"EVD_PIN": PIN, "EVD_TSA_CONFIRM_SIMULATED": "1"},
             timeout=15)
    out = _strip_color(p.stdout)
    assert "ERROR: --from-record is not valid JSON" in out, out[-500:]
    print("[ok] non-JSON spec → ERROR")


def test_4_top_level_not_object(work: Path):
    bad = work / "list.json"
    bad.write_text("[1, 2, 3]")
    p = _run(work, ["intake", "--from-record", str(bad)],
             extra_env={"EVD_PIN": PIN, "EVD_TSA_CONFIRM_SIMULATED": "1"},
             timeout=15)
    out = _strip_color(p.stdout)
    assert "must be a JSON object" in out, out[-500:]
    print("[ok] non-object top-level → ERROR")


def test_5_missing_required_field(work: Path):
    bad = work / "incomplete.json"
    # Omit investigator.email
    bad.write_text(json.dumps({
        "case_info":    {"case_number":"X", "case_name":"X", "court_agency":"X",
                         "jurisdiction":"X", "classification":"UNCLASSIFIED"},
        "investigator": {"name":"X", "badge_id":"X", "rank_title":"X",
                         "agency":"X", "phone":""},   # no email
        "collection":   {"collection_location":"X", "collection_method":"Direct",
                         "device_make_model":"X", "device_serial":"X", "notes":"X"},
    }))
    p = _run(work, ["intake", "--from-record", str(bad)],
             extra_env={"EVD_PIN": PIN, "EVD_TSA_CONFIRM_SIMULATED": "1"},
             timeout=30)
    out = _strip_color(p.stdout)
    assert "missing required field: investigator.email" in out, out[-500:]
    print("[ok] missing required field → ERROR with field path")


def test_6_bad_classification(work: Path):
    bad = work / "badclass.json"
    bad.write_text(json.dumps({
        "case_info":    {"case_number":"X","case_name":"X","court_agency":"X",
                         "jurisdiction":"X","classification":"PUBLIC"},   # not allowed
        "investigator": {"name":"X","badge_id":"X","rank_title":"X","agency":"X",
                         "email":"x@x.com","phone":""},
        "collection":   {"collection_location":"X","collection_method":"Direct",
                         "device_make_model":"X","device_serial":"X","notes":"X"},
    }))
    p = _run(work, ["intake", "--from-record", str(bad)],
             extra_env={"EVD_PIN": PIN, "EVD_TSA_CONFIRM_SIMULATED": "1"},
             timeout=30)
    out = _strip_color(p.stdout)
    assert "case_info.classification must be one of" in out, out[-500:]
    assert "'PUBLIC'" in out, out[-500:]
    print("[ok] invalid classification → ERROR listing allowed values")


def test_7_bad_method(work: Path):
    bad = work / "badmethod.json"
    bad.write_text(json.dumps({
        "case_info":    {"case_number":"X","case_name":"X","court_agency":"X",
                         "jurisdiction":"X","classification":"UNCLASSIFIED"},
        "investigator": {"name":"X","badge_id":"X","rank_title":"X","agency":"X",
                         "email":"x@x.com","phone":""},
        "collection":   {"collection_location":"X","collection_method":"Telepathy",
                         "device_make_model":"X","device_serial":"X","notes":"X"},
    }))
    p = _run(work, ["intake", "--from-record", str(bad)],
             extra_env={"EVD_PIN": PIN, "EVD_TSA_CONFIRM_SIMULATED": "1"},
             timeout=30)
    out = _strip_color(p.stdout)
    assert "collection.collection_method must be one of" in out, out[-500:]
    assert "'Telepathy'" in out, out[-500:]
    print("[ok] invalid collection method → ERROR listing allowed values")


def test_8_bad_email(work: Path):
    bad = work / "bademail.json"
    bad.write_text(json.dumps({
        "case_info":    {"case_number":"X","case_name":"X","court_agency":"X",
                         "jurisdiction":"X","classification":"UNCLASSIFIED"},
        "investigator": {"name":"X","badge_id":"X","rank_title":"X","agency":"X",
                         "email":"not-an-email","phone":""},
        "collection":   {"collection_location":"X","collection_method":"Direct",
                         "device_make_model":"X","device_serial":"X","notes":"X"},
    }))
    p = _run(work, ["intake", "--from-record", str(bad)],
             extra_env={"EVD_PIN": PIN, "EVD_TSA_CONFIRM_SIMULATED": "1"},
             timeout=30)
    out = _strip_color(p.stdout)
    assert "investigator.email invalid" in out, out[-500:]
    print("[ok] invalid email format → ERROR")


def test_9_wrong_pin(work: Path):
    spec = work / "spec_for_pin_test.json"
    spec.write_text(json.dumps({
        "case_info":    {"case_number":"X","case_name":"X","court_agency":"X",
                         "jurisdiction":"X","classification":"UNCLASSIFIED"},
        "investigator": {"name":"X","badge_id":"X","rank_title":"X","agency":"X",
                         "email":"x@x.com","phone":""},
        "collection":   {"collection_location":"X","collection_method":"Direct",
                         "device_make_model":"X","device_serial":"X","notes":"X"},
    }))
    p = _run(work, ["intake", "--from-record", str(spec)],
             extra_env={"EVD_PIN": "WrongPin99!", "EVD_TSA_CONFIRM_SIMULATED": "1"},
             timeout=30)
    out = _strip_color(p.stdout)
    assert "EVD_PIN env var is set but does not match" in out, out[-500:]
    print("[ok] wrong EVD_PIN → rejected without retry")


def main():
    if not SAMPLE_INTAKE.exists():
        print(f"[skip] sample intake file missing: {SAMPLE_INTAKE}")
        return

    # The failure-path tests don't actually need a unique evidence file — they
    # error out before the duplicate-detection step — so they could share a
    # workdir. But sharing means the FIRST failure test's `intake/audio.wav`
    # is still there for the second to find, which masks setup bugs.
    # Cheaper to give every test its own clean state.
    tests = [
        test_1_happy_path,
        test_2_missing_file,
        test_3_not_json,
        test_4_top_level_not_object,
        test_5_missing_required_field,
        test_6_bad_classification,
        test_7_bad_method,
        test_8_bad_email,
        test_9_wrong_pin,
    ]
    print(f"── Running {len(tests)} --from-record tests ──")
    for tfn in tests:
        work = _make_workdir()
        try:
            _setup_pin(work)
            tfn(work)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    print("\nAll --from-record tests passed.")


if __name__ == "__main__":
    main()
