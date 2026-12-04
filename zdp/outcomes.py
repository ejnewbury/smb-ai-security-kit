"""The rule the kit runs on: a fact and the inability to measure it are not the same answer.

  CONFIRMED = 0  the run produced a fact it can stand behind
  NO_MATCH  = 2  it looked, and there was nothing to act on, or a rule refused the action
  NOT_READ  = 3  it could not look, so nothing is claimed about what it could not see

In an exposure-window product this is not decoration. "This client does not run that software" and "we could
not read the client's inventory" both look like a clean report, and only one of them is true. Every answer
here names what it looked for and what it actually saw.
"""

CONFIRMED, NO_MATCH, NOT_READ = 0, 2, 3

CODE_NAME = {CONFIRMED: "CONFIRMED", NO_MATCH: "NO MATCH", NOT_READ: "NOT READ"}


def describe(code, looked_for, showed):
    name = CODE_NAME.get(code, "UNKNOWN CODE")
    return name + " — looked for " + str(looked_for) + "; the data showed: " + str(showed)


def worst(states):
    """The weakest fact the run produced. A run that could not look cannot be reported as clean."""
    if NOT_READ in states:
        return NOT_READ
    if NO_MATCH in states:
        return NO_MATCH
    return CONFIRMED
