"""A temporary detection for the matched CVE, plus a retro-hunt over the last 30 days of logs.

The parts that are not obvious:

- A rule that cannot be evaluated cannot certify anything. A detection with no signature, or a signature that
  is not a pattern, is reported as NOT READ rather than as "no hits". Silence is not the same as safety.
- The retro-hunt is bounded by a window, so a log line with no timestamp is not inside the window and not
  outside it. It is named as unjudgeable. Assuming a date for it is how a hunt quietly invents history.
- A hit outside the window is not a retro-hunt hit; the run says what it saw and where the boundary was.
- "No hits in the window" is a useful answer and is reported as NO MATCH, with the window stated, so the
  reader knows the hunt ran and found nothing rather than nothing having run.
"""

import re
from datetime import datetime, timedelta, timezone

from .outcomes import NO_MATCH, NOT_READ, describe

WINDOW_DAYS = 30
TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")


def parse_time(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def hunt(rule, lines, now=None, days=WINDOW_DAYS):
    if rule is None or not rule.get("signature"):
        return NOT_READ, None, describe(NOT_READ, "a detection rule with a signature", "there is none, so it cannot certify anything for this CVE"), None
    if lines is None:
        return NOT_READ, None, describe(NOT_READ, "the log corpus for the retro-hunt", "it could not be read, so the window was not searched"), None
    if not isinstance(rule.get("signature"), str):
        return NOT_READ, None, describe(NOT_READ, "a signature that can be evaluated", "it is not text, so the rule cannot be evaluated"), None
    start = parse_time(now)
    if start is None:
        return NOT_READ, None, describe(NOT_READ, "the end of the retro-hunt window", "no time is given, so the window has no end"), None

    window_start = start - timedelta(days=days)
    pattern = re.compile(rule["signature"], re.IGNORECASE)
    hits, unjudgeable, outside = [], [], []
    for i, line in enumerate(lines, 1):
        if not isinstance(line, dict):
            # a line that is not a record is named as it came in, so the reader can see what was skipped
            raw = str(line.get("_raw")) if isinstance(line, dict) else str(line)
            unjudgeable.append("line " + str(i) + ": could not be judged, not a record (" + raw + ")")
            continue
        t = parse_time(line.get("time"))
        if t is None:
            unjudgeable.append("line " + str(i) + ": could not be judged, no time, so it is neither inside nor outside the window")
            continue
        matched = bool(pattern.search(str(line.get("text", ""))))
        if window_start <= t <= start:
            if matched:
                hits.append((i, str(line.get("time")), str(line.get("text"))))
        elif matched:
            outside.append((i, str(line.get("time"))))

    code = NOT_READ if unjudgeable else (0 if hits else NO_MATCH)
    line = "RETRO-HUNT " + str(days) + " days, " + str(window_start.date()) + " to " + str(start.date()) + ": "
    if hits:
        line += str(len(hits)) + " hits " + "; ".join("line " + str(i) + " at " + t + " -> " + txt for i, t, txt in hits)
    else:
        line += "no hits inside the window; searched " + str(len(lines)) + " lines"
    if outside:
        line += "; matched outside the window and not counted: " + "; ".join("line " + str(i) + " at " + t for i, t in outside)
    if unjudgeable:
        line += "; could not judge: " + "; ".join(unjudgeable)
    return code, hits, line, window_start


def deploy(rule, asset):
    """The temporary detection is deployed for the window, and it is named as temporary."""
    if rule is None or not rule.get("signature"):
        return NOT_READ, describe(NOT_READ, "a rule to deploy for " + str(asset), "there is nothing to deploy")
    return 0, ("DEPLOYED temporary detection " + str(rule.get("rule_id", "unlabelled rule"))
               + " for " + str(asset) + "; it is a window control and is removed when the patch is verified, "
               "not left behind as if it were a permanent rule")
