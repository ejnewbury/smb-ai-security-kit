"""One place that reads files, so the CLI and the drill behave the same way.

A line that is not a record is kept as a record-shaped marker carrying its raw text, because the hunt has to
name it as unjudgeable rather than lose it. A file that cannot be read at all is an absence, and the run says
so instead of treating an empty result as a clean one.
"""

import json

from .outcomes import NOT_READ, describe


def read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh), None
    except (OSError, ValueError) as exc:
        return None, describe(NOT_READ, path, "it could not be read (" + type(exc).__name__ + ")")


def read_lines(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = []
            for raw in fh:
                if not raw.strip():
                    continue
                try:
                    lines.append(json.loads(raw))
                except ValueError:
                    lines.append({"_raw": raw.strip()})
            return lines, None
    except OSError as exc:
        return None, describe(NOT_READ, path, "it could not be read (" + type(exc).__name__ + ")")
