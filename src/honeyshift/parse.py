"""A small parser for the parts of shell syntax that intruders actually type.

A line becomes a list of (connector, pipeline). A pipeline is a list of
commands: ("simple", words, redirects), ("for", name, words, body) or
("group", body). A word is a list of (kind, text, quoted) segments.
"""
import re

OPS = ["2>&1", "&>>", "2>>", "&&", "||", ">>", "2>", "&>", ">&", "1>", ";", "|", "&", "<", ">", "(", ")", "\n"]
REDIRECTS = {"2>&1", "&>>", "2>>", ">>", "2>", "&>", ">&", "1>", "<", ">"}
MAX_TOKENS = 4000


class ParseError(Exception):
    pass


def _close_paren(s: str, i: int) -> int:
    depth, quote = 1, ""
    while i < len(s):
        c = s[i]
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    raise ParseError("unexpected end of file")


def _dollar(s, i, quoted):
    """Parse what follows a $ at s[i]. Returns (segment, next index)."""
    if s.startswith("$(", i):
        end = _close_paren(s, i + 2)
        return ("sub", s[i + 2:end], quoted), end + 1
    m = re.compile(r"\$(?:\{(\w+)[^}]*\}|(\w+|[?$#@!]))").match(s, i)
    if m:
        return ("var", m.group(1) or m.group(2), quoted), m.end()
    return ("lit", "$", quoted), i + 1


def tokenize(s: str) -> list:
    out, word, i = [], None, 0

    def add(kind, text, quoted):
        nonlocal word
        word = word if word is not None else []
        if kind == "lit" and word and word[-1][0] == "lit" and word[-1][2] == quoted:
            word[-1] = ("lit", word[-1][1] + text, quoted)
        else:
            word.append((kind, text, quoted))

    def flush():
        nonlocal word
        if word is not None:
            out.append(("word", word))
            word = None

    while i < len(s):
        if len(out) > MAX_TOKENS:
            raise ParseError("line too long")
        c = s[i]
        if c in " \t\r":
            flush()
            i += 1
        elif c == "#" and word is None:
            while i < len(s) and s[i] != "\n":
                i += 1
        elif c == "\\":
            if s[i + 1:i + 2] != "\n":
                add("lit", s[i + 1:i + 2], True)
            i += 2
        elif c == "'":
            end = s.find("'", i + 1)
            if end < 0:
                raise ParseError("unexpected EOF while looking for matching `''")
            add("lit", s[i + 1:end], True)
            i = end + 1
        elif c == '"':
            i += 1
            add("lit", "", True)
            while True:
                if i >= len(s):
                    raise ParseError("unexpected EOF while looking for matching `\"'")
                if s[i] == '"':
                    i += 1
                    break
                if s[i] == "\\" and s[i + 1:i + 2] in ('"', "\\", "$", "`"):
                    add("lit", s[i + 1], True)
                    i += 2
                elif s[i] == "$":
                    seg, i = _dollar(s, i, True)
                    add(*seg)
                else:
                    add("lit", s[i], True)
                    i += 1
        elif c == "`":
            end = s.find("`", i + 1)
            if end < 0:
                raise ParseError("unexpected EOF while looking for matching ``'")
            add("sub", s[i + 1:end], False)
            i = end + 1
        elif c == "$":
            seg, i = _dollar(s, i, False)
            add(*seg)
        else:
            op = next((o for o in OPS if s.startswith(o, i)
                       and not (o[0] in "12" and word is not None)), None)
            if op:
                flush()
                out.append(("op", op))
                i += len(op)
            else:
                add("lit", c, False)
                i += 1
    flush()
    return out


class _Parser:
    def __init__(self, tokens):
        self.t, self.i = tokens, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else ("end", None)

    def is_word(self, *names):
        kind, w = self.peek()
        return kind == "word" and len(w) == 1 and w[0][0] == "lit" and not w[0][2] and w[0][1] in names

    def skip(self):
        while self.peek() in (("op", ";"), ("op", "\n")):
            self.i += 1

    def lines(self, *stops, depth=0):
        if depth > 12:
            raise ParseError("nested too deeply")
        out, link = [], ";"
        self.skip()
        while self.peek()[0] != "end":
            if self.is_word(*stops) or (")" in stops and self.peek() == ("op", ")")):
                return out
            pipe = [self.command(depth)]
            while self.peek() == ("op", "|"):
                self.i += 1
                pipe.append(self.command(depth))
            out.append((link, pipe))
            kind, op = self.peek()
            link = ";"
            if kind == "op" and op in ("&&", "||", "&", ";", "\n"):
                self.i += 1
                link = op if op in ("&&", "||") else ";"
                self.skip()
        if stops:
            raise ParseError("syntax error: unexpected end of file")
        return out

    def command(self, depth):
        if self.peek() == ("op", "("):
            self.i += 1
            body = self.lines(")", depth=depth + 1)
            self.i += 1
            return ("group", body)
        if self.is_word("for"):
            self.i += 1
            kind, w = self.peek()
            if kind != "word":
                raise ParseError("syntax error near unexpected token")
            name, words = w[0][1], []
            self.i += 1
            if self.is_word("in"):
                self.i += 1
                while self.peek()[0] == "word":
                    words.append(self.peek()[1])
                    self.i += 1
            self.skip()
            if not self.is_word("do"):
                raise ParseError("syntax error: expected `do'")
            self.i += 1
            body = self.lines("done", depth=depth + 1)
            self.i += 1
            return ("for", name, words, body)
        words, redirects = [], []
        while True:
            kind, v = self.peek()
            if kind == "word":
                words.append(v)
                self.i += 1
            elif kind == "op" and v in REDIRECTS:
                self.i += 1
                if v == "2>&1":
                    redirects.append((v, None))
                    continue
                kind, target = self.peek()
                if kind != "word":
                    raise ParseError("syntax error near unexpected token `newline'")
                redirects.append((v, target))
                self.i += 1
            else:
                break
        if not words and not redirects:
            raise ParseError(f"syntax error near unexpected token `{v or 'newline'}'".replace("\n", "newline"))
        return ("simple", words, redirects)


def parse(line: str):
    return _Parser(tokenize(line)).lines()
