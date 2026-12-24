"""`python -m soc_core.dashboard` -- the development server.

A refused bind exits non-zero with the reason on stderr rather than a
traceback: this is a start-up configuration error, and the operator reading
it wants the sentence, not the stack.
"""
import sys

from soc_core.dashboard.app import InsecureBindError, main

try:
    main()
except InsecureBindError as exc:
    print(f"soc-dashboard: {exc}", file=sys.stderr)
    raise SystemExit(2)
