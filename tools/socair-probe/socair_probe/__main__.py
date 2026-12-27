"""Entry point: one request on standard input, one answer on standard output.

Exit 0 with an answer, including one whose measurement records an endpoint
error; 2 for a request this helper does not accept; 1 for anything else.
Diagnostics go to standard error, which Socair quotes, briefly, when the
helper fails.
"""

from __future__ import annotations

import sys
from typing import TextIO

from . import backdoor, evalsuites, garak, greedy, quantdiff, refusal, stackdiff, trigger
from .protocol import RequestError, dumps, parse_request

_MAX_REQUEST = 1 << 20


def suite(probe_pack: str | None):
    """The suite a probe pack names; anything else is the greedy agreement
    skeleton, which reads a probe-pack file itself."""
    # Trigger confirmation (#284): the triggers Tier 1 found, run on the model.
    if probe_pack == "builtin:trigger-confirmation":
        return trigger.measure
    # Refusal regression (#156): the model against its declared base.
    if probe_pack == refusal.PACK:
        return refusal.measure
    # Quantization differential (#155): quantized format against full precision.
    if probe_pack == quantdiff.PACK:
        return quantdiff.measure
    # Serving-stack differential (#20): same checkpoint across two stacks/configs.
    if probe_pack == stackdiff.PACK:
        return stackdiff.measure
    # Behavioral suites (#157): lm-evaluation-harness and UK AISI Inspect AI.
    if evalsuites.matches(probe_pack):
        return evalsuites.measure
    # NVIDIA Garak behavioral red-teaming (#157, #386): opt-in sandbox adapter.
    if garak.handles(probe_pack):
        return garak.measure
    # Experimental backdoor scanner (#19): advisory and LEAD-only.
    if backdoor.matches(probe_pack):
        return backdoor.measure
    return greedy.measure


def main(stdin: TextIO | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    try:
        req = parse_request(stdin.read(_MAX_REQUEST))
        answer = dumps(suite(req.probe_pack)(req))
    except RequestError as e:
        print(f"socair-probe: {e}", file=stderr)
        return 2
    if len(answer.encode()) > req.max_response_bytes:
        print(f"socair-probe: the answer is over the {req.max_response_bytes}-byte limit", file=stderr)
        return 1
    stdout.write(answer)
    stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
