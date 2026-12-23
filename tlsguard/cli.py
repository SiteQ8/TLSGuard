"""The command line of TLSGuard."""
from __future__ import annotations

import argparse
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import List

from . import __version__
from .audit import DEFAULT_PORT, audit_host, parse_target
from .grading import GRADES
from . import report

_RANK = GRADES + ["ERR"]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlsguard",
        description="Checks how the TLS of your servers is set and grades it.",
        epilog="Use it only on servers you own or have written permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"tlsguard {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Audit one host or many.")
    scan.add_argument("targets", nargs="*", default=[],
                      help="Hosts, for example www.bank.example or www.bank.example:8443.")
    scan.add_argument("--from-file", metavar="PATH",
                      help="Read the hosts from a file, one on each line.")
    scan.add_argument("--format", choices=["text", "json"], default="text",
                      help="How to print the result.")
    scan.add_argument("--timeout", type=float, default=8.0,
                      help="Seconds to wait for each connection.")
    scan.add_argument("--min-expiry-days", type=int, default=30,
                      help="Lower the grade when the certificate ends within so many days.")
    scan.add_argument("--concurrency", type=int, default=8,
                      help="How many hosts at once.")
    scan.add_argument("--no-protocols", action="store_true",
                      help="Do not ask for each version of TLS.")
    scan.add_argument("--no-hsts", action="store_true",
                      help="Do not look for the HSTS header.")
    scan.add_argument("--fail-under", metavar="GRADE", type=str.upper, choices=GRADES,
                      help="End with 1 if a host is graded below this: A+, A, B, C or F.")
    scan.add_argument("--no-color", action="store_true", help="Print without colour.")

    sub.add_parser("version", help="Print the version.")
    return parser


def _collect_targets(args) -> List[str]:
    targets = list(args.targets)
    if args.from_file:
        try:
            with open(args.from_file, "r", encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    s = raw.strip()
                    if s and not s.startswith("#"):
                        targets.append(s)
        except OSError as exc:
            print(f"Could not read {args.from_file}: {exc.strerror or exc}", file=sys.stderr)
            raise SystemExit(2)  # going on without the list would pass a pipeline that checked nothing
    return targets


def _run_scan(args) -> int:
    targets = _collect_targets(args)
    if not targets:
        print("No hosts given. Name one, or use --from-file.", file=sys.stderr)
        return 2

    pairs = [parse_target(t, DEFAULT_PORT) for t in targets]

    def run(pair):
        host, port = pair
        return audit_host(
            host, port,
            timeout=args.timeout,
            min_expiry_days=args.min_expiry_days,
            check_protocols=not args.no_protocols,
            check_hsts=not args.no_hsts,
        )

    workers = max(1, min(args.concurrency, len(pairs)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        audits = list(pool.map(run, pairs))

    if args.format == "json":
        print(report.format_json(audits, __version__))
    else:
        # a terminal gets colours and lines that fit it, a file gets neither
        screen = sys.stdout.isatty()
        width = shutil.get_terminal_size().columns if screen else None
        print(report.format_text(audits, use_color=screen and not args.no_color, width=width))

    if args.fail_under:
        limit = _RANK.index(args.fail_under)
        worst = max(_RANK.index(a.grade) for a in audits)
        if worst > limit:
            return 1
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "version":
            print(f"tlsguard {__version__}")
            return 0
        parser.print_help()
        return 0
    except BrokenPipeError:
        import os
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
