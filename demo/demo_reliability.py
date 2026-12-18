#!/usr/bin/env python3
"""
demo_reliability.py — a guided simulation of the Evidence Reliability Engine.

Builds five evidence records spanning the quality spectrum — from a pristine,
court-ready exhibit down to a tampered one — runs each through analyze_record(),
and prints score, classification, confidence, the six dimension sub-scores, and
the individual findings. Nothing here touches crypto or the network; it exercises
the scoring/classification logic of core/evidence_reliability.py only.
"""
import datetime as dt

# Allow running from anywhere (e.g. python demo/demo_reliability.py) by adding
# the project root — the parent of this file's directory — to the import path.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import evidence_reliability as R

# ── helpers ───────────────────────────────────────────────────────────────────
NOW = dt.datetime.now(dt.timezone.utc)
def iso(offset_min=0):
    return (NOW + dt.timedelta(minutes=offset_min)).strftime("%Y-%m-%dT%H:%M:%SZ")

C  = {"green": "\033[92m", "yellow": "\033[93m", "red": "\033[91m",
      "cyan": "\033[96m", "bold": "\033[1m", "dim": "\033[2m", "off": "\033[0m"}
def band_color(cls):
    return {"HIGHLY_RELIABLE": C["green"], "RELIABLE": C["green"],
            "MODERATELY_RELIABLE": C["yellow"], "LOW_RELIABILITY": C["red"],
            "INVALID": C["red"]}.get(cls, C["off"])
SEV_COLOR = {"CRITICAL": C["red"], "HIGH": C["red"], "MEDIUM": C["yellow"],
             "LOW": C["cyan"], "INFO": C["dim"]}

# ── a fully-populated, clean baseline record we then degrade per scenario ───────
def gold_record():
    return {
        "schema_version": "8.0",
        "evidence_id": "EVD-GOLD01",
        "logged_at": iso(-120),
        "status": "ACTIVE",
        "signature": "ed25519:" + "a" * 128,
        "hashes": {"sha256": "a" * 64, "sha512": "b" * 128, "md5": "c" * 32},
        "file": {"name": "scene_photo.jpg", "size_bytes": 4823002,
                 "extension": ".jpg"},
        "case_info": {"case_number": "2026-CR-00417",
                      "classification": "CONFIDENTIAL"},
        "investigator": {"name": "Det. A. Putri", "badge_id": "BPK-2231",
                         "agency": "Polri Cyber Unit"},
        "witness": {"name": "Sgt. R. Halim", "badge_id": "BPK-1180",
                    "agency": "Polri Cyber Unit"},
        "collection": {"collection_location": "Jl. Merdeka 12, Jakarta",
                       "date_taken": iso(-300),
                       "notes": "Seized from suspect workstation during "
                                "authorised search; bagged and sealed on site."},
        "timestamp": {"type": "RFC3161_REAL", "status": "VERIFIED",
                      "legally_trusted": True,
                      "tsa_url": "http://timestamp.digicert.com",
                      "trust_note": "RFC 3161 token validated (granted; imprint matches)"},
        "chain_of_custody": [
            {"timestamp": iso(-120), "action": "INITIAL_INTAKE",
             "handler": "Det. A. Putri", "badge_id": "BPK-2231",
             "agency": "Polri Cyber Unit", "to_status": "ACTIVE"},
            {"timestamp": iso(-60), "action": "TRANSFER",
             "handler": "Lab Tech M. Sari", "badge_id": "BPK-3390",
             "agency": "Polri Forensic Lab", "to_status": "ACTIVE"},
        ],
        "integrity_checks": [
            {"checked_at": iso(-10), "hash_match": True,
             "signature_valid": True, "status": "VERIFIED"},
        ],
        "auto_scan": {"scan_status": "CLEAN",
                      "image_exif": {"date_taken": iso(-300),
                                     "software": "Canon EOS",
                                     "raw_exif_count": 42},
                      "file_system": {"fs_created": iso(-305),
                                      "fs_modified": iso(-305)},
                      "image_width": 4000, "image_height": 3000},
    }

# ── the registry + audit corroboration the engine can cross-check against ───────
def gold_registry():
    return {"EVD-GOLD01": {"sha256": "a" * 64, "status": "ACTIVE",
                           "logged_at": iso(-120)}}

# ── five scenarios ──────────────────────────────────────────────────────────────
def scenario_gold():
    return ("1. PRISTINE — court-ready exhibit",
            "Real validated TSA timestamp, witness present, full EXIF, "
            "verified integrity check, registry agrees.",
            gold_record(), gold_registry())

def scenario_sparse():
    r = gold_record()
    r["evidence_id"] = "EVD-SPRSE2"
    r.pop("witness", None)                       # no second handler
    r["auto_scan"]["image_exif"] = {}            # camera stripped EXIF
    r["auto_scan"].pop("file_system", None)
    r["collection"].pop("collection_location", None)
    db = {"EVD-SPRSE2": {"sha256": "a" * 64, "status": "ACTIVE"}}
    return ("2. SPARSE — clean but thin metadata",
            "Bytes intact and signed, but no witness, no EXIF, no filesystem "
            "times. Honest record that simply lacks corroboration.",
            r, db)

def scenario_unverified_time():
    r = gold_record()
    r["evidence_id"] = "EVD-NOTSA3"
    r["timestamp"] = {"type": "SIMULATED", "status": "SIMULATED",
                      "legally_trusted": False,
                      "trust_note": "SIMULATED — TSA unreachable, user-confirmed"}
    db = {"EVD-NOTSA3": {"sha256": "a" * 64, "status": "ACTIVE"}}
    return ("3. UNTRUSTED TIME — simulated timestamp",
            "Everything fine except the timestamp was simulated (no trusted "
            "time anchor). Should dent TRUST, not invalidate the record.",
            r, db)

def scenario_temporal_conflict():
    r = gold_record()
    r["evidence_id"] = "EVD-TCONF4"
    # EXIF capture date AFTER the file was logged — physically impossible.
    r["auto_scan"]["image_exif"]["date_taken"] = iso(+600)
    r["collection"]["date_taken"] = iso(+600)
    db = {"EVD-TCONF4": {"sha256": "a" * 64, "status": "ACTIVE"}}
    return ("4. TIMELINE CONFLICT — capture after intake",
            "EXIF says the photo was taken AFTER it was booked into evidence. "
            "A serious consistency/temporal anomaly a reviewer must explain.",
            r, db)

def scenario_tampered():
    r = gold_record()
    r["evidence_id"] = "EVD-TAMPR5"
    # An integrity check that found a hash mismatch → FATAL.
    r["integrity_checks"] = [
        {"checked_at": iso(-5), "hash_match": False,
         "signature_valid": False, "status": "TAMPERED"}]
    # Registry hash disagrees with the record hash → second FATAL trigger.
    db = {"EVD-TAMPR5": {"sha256": "DEADBEEF" * 8, "status": "ACTIVE"}}
    return ("5. TAMPERED — integrity failure",
            "A logged integrity check found a hash mismatch AND the registry's "
            "stored hash disagrees. Must short-circuit to score 0 / INVALID.",
            r, db)

SCENARIOS = [scenario_gold, scenario_sparse, scenario_unverified_time,
             scenario_temporal_conflict, scenario_tampered]

# ── runner ──────────────────────────────────────────────────────────────────────
def run():
    W = 72  # inner width between the ║ borders
    def boxline(text):
        # pad/truncate the visible text to exactly W chars, then frame it
        return f"{C['bold']}║{text[:W]:<{W}}║{C['off']}"
    print(f"\n{C['bold']}╔{'═'*W}╗{C['off']}")
    print(boxline("  EVIDENCE RELIABILITY ENGINE — SIMULATION"))
    print(boxline(f"  methodology {R.METHODOLOGY_VERSION}  · six weighted "
                  f"dimensions · transparent findings"))
    print(f"{C['bold']}╚{'═'*W}╝{C['off']}")

    summary_rows = []
    for make in SCENARIOS:
        title, blurb, record, db = make()
        report = R.analyze_record(record, db=db)

        bc = band_color(report.classification)
        print(f"\n{C['bold']}{'─'*74}{C['off']}")
        print(f"{C['bold']}{title}{C['off']}")
        print(f"{C['dim']}{blurb}{C['off']}")
        print(f"  evidence_id     : {report.evidence_id}")
        print(f"  SCORE           : {bc}{C['bold']}{report.score:>3}/100{C['off']}")
        print(f"  CLASSIFICATION  : {bc}{report.classification}{C['off']}")
        print(f"  CONFIDENCE      : {report.confidence}", end="")
        if report.confidence_factors:
            print(f"  {C['dim']}(downgraded: "
                  f"{', '.join(report.confidence_factors)}){C['off']}")
        else:
            print()
        if report.fatal_findings:
            print(f"  {C['red']}{C['bold']}FATAL           : "
                  f"{', '.join(report.fatal_findings)} "
                  f"→ score forced to 0{C['off']}")

        # dimension sub-scores
        print(f"  {C['bold']}dimensions{C['off']} "
              f"{C['dim']}(weight × sub-score){C['off']}")
        for name, ds in report.dimensions.items():
            d = ds.to_dict()
            sub = d.get("subscore", "—")
            wt  = d.get("weight", "—")
            fc  = d.get("finding_count", 0)
            flag = "" if fc == 0 else f"  {C['dim']}({fc} finding(s)){C['off']}"
            # name column is 17 wide (len of the longest, TEMPORAL_VALIDITY);
            # weight padded to a fixed width so subscore lines up on every row.
            print(f"      {name:<17} weight={str(wt):<5} "
                  f"subscore={str(sub):>3}/100{flag}")

        # findings
        if report.findings:
            print(f"  {C['bold']}findings ({len(report.findings)}):{C['off']}")
            for f in report.findings:
                fd = f.to_dict()
                sev = fd.get("severity", "INFO")
                col = SEV_COLOR.get(sev, C["off"])
                code = fd.get("code", "----")
                msg = fd.get("message", fd.get("title", ""))
                print(f"      {col}[{sev:<8}] {code:<9}{C['off']} {msg}")
        else:
            print(f"  {C['green']}findings: none — clean across all checks{C['off']}")

        summary_rows.append((title.split('—')[0].strip(), report.score,
                             report.classification, report.confidence,
                             bc))

    # comparative table
    print(f"\n{C['bold']}{'═'*74}{C['off']}")
    print(f"{C['bold']}COMPARATIVE SUMMARY{C['off']}")
    print(f"  {'scenario':<28}{'score':>6}  {'classification':<22}{'confidence'}")
    print(f"  {'-'*28}{'-'*6}  {'-'*22}{'-'*12}")
    for name, score, cls, conf, bc in summary_rows:
        print(f"  {name:<28}{bc}{score:>6}{C['off']}  "
              f"{bc}{cls:<22}{C['off']}{conf}")
    print()
    print(f"{C['dim']}Note: the engine scores how the evidence was HANDLED, not "
          f"whether the underlying\nevent is true. A high score is not proof; a "
          f"low score is not deception (limitation L1).{C['off']}\n")

if __name__ == "__main__":
    run()
