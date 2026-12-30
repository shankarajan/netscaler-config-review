import argparse
import sys
from pathlib import Path

from .check import check


def main():
    parser = argparse.ArgumentParser(prog="netscaler_review")
    parser.add_argument("config", help="a copy of ns.conf")
    args = parser.parse_args()
    try:
        findings, counts = check(Path(args.config).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, IndexError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print(f"Commands read: {counts['commands']}  TLS virtual servers: {counts['tls']}  Findings: {len(findings)}")
    for severity, item, text in findings:
        print(f"  {severity:<6} {item}: {text}")
    return 1 if any(f[0] in ("high", "medium") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
