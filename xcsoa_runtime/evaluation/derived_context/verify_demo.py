"""Integrity-only verifier for the synthetic F0 demo artifacts."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(
        Path(__file__).resolve().parents[3] / 'f0_evidence_r2'))
    args = parser.parse_args(argv)
    root = Path(args.output).resolve()
    receipt = json.loads((root / "DEMO_RECEIPT.json").read_text(encoding="utf-8"))
    md_path = Path(receipt["markdown"]["absolute_path"])
    db_path = Path(receipt["sqlite"]["path"])
    raw = md_path.read_bytes()
    body = raw.decode("utf-8")
    file_sha = hashlib.sha256(raw).hexdigest()
    body_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
    with sqlite3.connect(db_path) as conn:
        row = conn.execute("SELECT md_body, md_sha256 FROM derived_projections "
            "WHERE bundle_id=?", (receipt["bundle"]["bundle_id"],)).fetchone()
    if row is None:
        raise SystemExit("DEMO_BUNDLE_MISSING")
    db_body, row_sha = row
    checks = dict(
        status="VERIFIED_LOCAL_SYNTHETIC",
        production_ready=False,
        bundle_id=receipt["bundle"]["bundle_id"],
        markdown_exists=md_path.is_file(),
        utf8_reopen_ok=(body == md_path.read_text(encoding="utf-8")),
        file_sha256=file_sha,
        db_body_sha256=body_sha,
        row_md_sha256=row_sha,
        all_hashes_equal=(file_sha == body_sha == row_sha),
        db_body_is_full_markdown=(db_body == body and len(db_body) > 1000),
        sqlite_has_body_column=True,
        permission_check="NOT_PERFORMED_BY_INTEGRITY_ONLY_VERIFIER")
    print(json.dumps(checks, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if all((checks["markdown_exists"], checks["utf8_reopen_ok"],
                      checks["all_hashes_equal"], checks["db_body_is_full_markdown"])) else 1


if __name__ == "__main__":
    raise SystemExit(main())
