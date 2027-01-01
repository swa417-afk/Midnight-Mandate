"""CLI for exporting and verifying unsigned Merkle evidence checkpoints."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .merkle import (
    create_journal_checkpoint,
    create_journal_inclusion_proof,
    verify_inclusion_proof,
    verify_journal_checkpoint,
)


def _emit(value: dict, output: str | None) -> None:
    rendered = json.dumps(value, indent=2, sort_keys=True)
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as stream:
            stream.write(rendered + "\n")
        print(f"Wrote unsigned evidence artifact: {path}")
    else:
        print(rendered)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="midnight_mandate.merkle_cli")
    sub = parser.add_subparsers(dest="command", required=True)

    checkpoint = sub.add_parser("checkpoint", help="export a Merkle checkpoint for the verified journal")
    checkpoint.add_argument("--dir", default="./mandate-data")
    checkpoint.add_argument("--out")

    proof = sub.add_parser("proof", help="export an inclusion proof for one journal event")
    proof.add_argument("--dir", default="./mandate-data")
    proof.add_argument("--seq", type=int, required=True)
    proof.add_argument("--out")

    check_cp = sub.add_parser("verify-checkpoint", help="compare an unsigned checkpoint with the current journal")
    check_cp.add_argument("--dir", default="./mandate-data")
    check_cp.add_argument("--checkpoint", required=True)

    check_proof = sub.add_parser("verify-proof", help="verify a digest inclusion path against a trusted root")
    check_proof.add_argument("--proof", required=True)
    check_proof.add_argument("--root", required=True)
    check_proof.add_argument("--subject")
    check_proof.add_argument("--checkpoint-digest")

    args = parser.parse_args(argv)

    if args.command == "verify-proof":
        proof_value = json.loads(Path(args.proof).read_text(encoding="utf-8"))
        ok = verify_inclusion_proof(
            proof_value,
            args.root,
            expected_subject=args.subject,
            expected_checkpoint_digest=args.checkpoint_digest,
        )
        print(json.dumps({
            "ok": ok,
            "root": args.root,
            "subject": args.subject or proof_value.get("subject"),
            "checkpoint_digest": proof_value.get("checkpoint_digest"),
            "signature_status": "UNSIGNED",
            "verification_scope": "MERKLE_DIGEST_INCLUSION_ONLY",
        }, indent=2))
        return 0 if ok else 1

    # Avoid schema initialization, simulator setup and clock writes.
    uri = (Path(args.dir).resolve() / "mandate.sqlite3").as_uri()
    try:
        conn = sqlite3.connect(uri + "?mode=ro", uri=True)
    except sqlite3.Error as exc:
        parser.error(f"cannot open journal for reading: {exc}")
    try:
        # Pin verification, event selection and proof construction to one snapshot.
        conn.execute("BEGIN")
        if args.command == "checkpoint":
            _emit(create_journal_checkpoint(conn), args.out)
            return 0
        if args.command == "proof":
            _emit(create_journal_inclusion_proof(conn, args.seq), args.out)
            return 0
        if args.command == "verify-checkpoint":
            checkpoint_value = json.loads(Path(args.checkpoint).read_text(encoding="utf-8"))
            result = verify_journal_checkpoint(conn, checkpoint_value)
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        parser.error("unsupported command")
        return 2
    except (sqlite3.Error, OSError, ValueError) as exc:
        parser.error(str(exc))
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
