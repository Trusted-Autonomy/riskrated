"""`rr privacy <command>`: personal-data tooling. Each command lives in its own module.

    rr privacy candidates   list code that looks like personal data (finder_cli)
    rr privacy regimes      list or show the regime profiles (regimes_cli)
    rr privacy where        list where each personal-data system stores and sends data (where_cli)
"""

from __future__ import annotations

import sys
from collections.abc import Sequence

USAGE = "usage: rr privacy candidates|regimes|where [options]"


def main(argv: Sequence[str]) -> int:
    args = list(argv)
    if not args or args[0] in {"-h", "--help"}:
        print(USAGE)
        return 0 if args else 2
    if args[0] == "candidates":
        from .finder_cli import main as candidates_main

        return candidates_main(args[1:])
    if args[0] == "regimes":
        from .regimes_cli import main as regimes_main

        return regimes_main(args[1:])
    if args[0] == "where":
        from .where_cli import main as where_main

        return where_main(args[1:])
    print(f"rr privacy: unknown command {args[0]!r}\n{USAGE}", file=sys.stderr)
    return 2
