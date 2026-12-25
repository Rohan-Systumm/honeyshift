"""Matching for attacker-supplied patterns.

Python's `re` can be made to backtrack for hours by a crafted pattern, which
would freeze every session. Patterns made of literals and `.*` are matched by
a linear scan here; anything richer reaches `re` only with one quantifier,
and never one that repeats a group.
"""
import re

MAX_LINE = 400
_META = set(".[]()*+?{}^$|\\")


def _linear(alt: str):
    """Compile literals, `.*` and anchors into a scanner, or None if richer."""
    start = alt.startswith("^")
    alt = alt[1:] if start else alt
    end = alt.endswith("$") and not alt.endswith("\\$")
    alt = alt[:-1] if end else alt
    parts, cur, i = [], "", 0
    while i < len(alt):
        c = alt[i]
        if alt.startswith(".*", i):
            parts.append(cur)
            cur, i = "", i + 2
            continue
        if c == "\\" and i + 1 < len(alt) and not alt[i + 1].isalnum():
            cur, i = cur + alt[i + 1], i + 2
            continue
        if c in _META:
            return None
        cur, i = cur + c, i + 1
    parts.append(cur)

    def match(s: str) -> bool:
        if start and not s.startswith(parts[0]):
            return False
        pos = 0
        for p in parts:
            at = s.find(p, pos)
            if at < 0:
                return False
            pos = at + len(p)
        if not end:
            return True
        if len(parts) == 1 and start:
            return s == parts[0]
        return s.endswith(parts[-1]) and pos <= len(s)

    return match


def compile_pattern(pattern: str, icase: bool = False, extended: bool = False, fixed: bool = False):
    """Return a function str -> bool."""
    pattern = pattern[:200]
    if icase:
        pattern = pattern.lower()

    def wrap(fn):
        return lambda s: fn(s[:MAX_LINE].lower() if icase else s[:MAX_LINE])

    if fixed:
        return wrap(lambda s: pattern in s)
    if not extended:  # in basic syntax \| ( ) + ? have the opposite escaping
        pattern = re.sub(r"\\([|()+?{}])|([|()+?{}])",
                         lambda m: m.group(1) or "\\" + m.group(2), pattern)
    alts = re.split(r"(?<!\\)\|", pattern) if not re.search(r"(?<!\\)\(", pattern) else [pattern]
    scanners = [_linear(a) for a in alts]
    if all(scanners):
        return wrap(lambda s: any(f(s) for f in scanners))
    repeats = re.findall(r"(?<!\\)[*+?{]", pattern)
    if len(repeats) <= 1 and not re.search(r"\)[*+?{]", pattern):
        try:
            rx = re.compile(pattern)
            return wrap(lambda s: rx.search(s) is not None)
        except (re.error, OverflowError, RecursionError):
            pass
    literal = "".join(c for c in pattern if c not in _META)
    return wrap(lambda s: literal in s)
