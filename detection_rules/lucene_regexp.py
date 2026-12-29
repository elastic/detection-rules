# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

"""Offline syntax check for Lucene ``RegExp`` patterns.

Elasticsearch evaluates EQL ``regex``/``regex~`` and ES|QL ``RLIKE`` with Lucene's
``org.apache.lucene.util.automaton.RegExp`` (syntax flags ``ALL``), not Python ``re``.
The dialects differ: ``[a-z_.-]`` compiles in Python, but Lucene reads ``.-]`` as a range
that consumes the closing bracket, so the rule fails on every execution.

This module ports Lucene's recursive-descent parser and only reports whether a pattern
parses. It does not build the automaton, so "too complex" (determinized states) errors
are out of scope.

The grammar is the same from Lucene 9.12 (stack 8.19) to 10.x (stack 9.x) with one exception:
since Lucene 10.2 (stack 9.1) an escaped character inside a class can no longer start a range,
so ``[\\.-]`` parses there. This port follows the older, stricter reading so that a pattern
which passes here parses on every supported stack.
"""

from collections.abc import Iterable

_DIGITS = "0123456789"
_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_PREDEFINED_CLASSES = "dDwWsS"
_JAVA_INT_MAX = 2**31 - 1


class LuceneRegexError(ValueError):
    """Raised when Elasticsearch would reject a pattern as an invalid Lucene regex."""


class _Parser:
    """Port of the ``RegExp`` grammar from Lucene's ``RegExp.java``."""

    def __init__(self, pattern: str) -> None:
        self.s = pattern
        self.pos = 0

    def more(self) -> bool:
        return self.pos < len(self.s)

    def peek(self, chars: str) -> bool:
        return self.more() and self.s[self.pos] in chars

    def match(self, c: str) -> bool:
        if self.more() and self.s[self.pos] == c:
            self.pos += 1
            return True
        return False

    def next(self) -> str:
        if not self.more():
            raise LuceneRegexError("unexpected end-of-string")
        c = self.s[self.pos]
        self.pos += 1
        return c

    def error(self, msg: str) -> LuceneRegexError:
        return LuceneRegexError(f"{msg} at position {self.pos}")

    def integer(self, start: int) -> int:
        """Read the digits from ``start`` like Java's ``Integer.parseInt``, which overflows above 2^31 - 1."""
        text = self.s[start : self.pos]
        value = int(text)
        if value > _JAVA_INT_MAX:
            raise LuceneRegexError(f'For input string: "{text}"')
        return value

    def invalid_escape(self) -> None:
        """Raise if a consumed '\\' precedes a letter; only d, D, s, S, w and W form an escape."""
        if self.peek(_LETTERS):
            raise LuceneRegexError(f"invalid character class \\{ord(self.next())}")

    def parse(self) -> None:
        """regexp ::= unionexp."""
        if not self.s:
            return
        self.union()
        if self.more():
            raise self.error("end-of-string expected")

    def union(self) -> None:
        """unionexp ::= interexp ('|' interexp)*."""
        self.inter()
        while self.match("|"):
            self.inter()

    def inter(self) -> None:
        """interexp ::= concatexp ('&' concatexp)*."""
        self.concat()
        while self.match("&"):
            self.concat()

    def concat(self) -> None:
        """concatexp ::= repeatexp+."""
        self.repeat()
        while self.more() and not self.peek(")|&"):
            self.repeat()

    def repeat(self) -> None:
        """repeatexp ::= complexp ('?' | '*' | '+' | '{n}' | '{n,}' | '{n,m}')*."""
        self.compl()
        while self.peek("?*+{"):
            if not self.match("{"):
                self.pos += 1
                continue
            start = self.pos
            while self.peek(_DIGITS):
                self.pos += 1
            if start == self.pos:
                raise self.error("integer expected")
            low = high = self.integer(start)
            if self.match(","):
                start = self.pos
                while self.peek(_DIGITS):
                    self.pos += 1
                high = self.integer(start) if start != self.pos else low
            if high < low:
                raise LuceneRegexError(f"invalid repetition range(out of order): {low}..{high}")
            if not self.match("}"):
                raise self.error("expected '}'")

    def compl(self) -> None:
        """complexp ::= '~' complexp | charclassexp."""
        if self.match("~"):
            self.compl()
        else:
            self.char_class_exp()

    def char_class_exp(self) -> None:
        """charclassexp ::= '[' '^'? charclasses ']' | simpleexp."""
        if not self.match("["):
            self.simple()
            return
        _ = self.match("^")
        self.char_classes()
        if not self.match("]"):
            raise self.error("expected ']'")

    def char_classes(self) -> None:
        """charclasses ::= (charexp ('-' charexp)?)+, where '-' before ']' still starts a range."""
        while True:
            if self.match("\\"):
                if self.peek(_PREDEFINED_CLASSES + "\\"):
                    # \d, \w, ... or a literal backslash; neither can start a range.
                    self.pos += 1
                    if self.more() and not self.peek("]"):
                        continue
                    break
                self.invalid_escape()
                self.pos -= 1  # plain escaped character, re-read below
            start = self.char_exp()
            if self.match("-"):
                end = self.char_exp()
                if ord(start) > ord(end):
                    raise LuceneRegexError(f"invalid range: from ({ord(start)}) cannot be > to ({ord(end)})")
            if not (self.more() and not self.peek("]")):
                break

    def simple(self) -> None:
        """simpleexp ::= '.' | '#' | '@' | '"' str '"' | '(' unionexp? ')' | '<' n '-' m '>' | charexp."""
        if self.match(".") or self.match("#") or self.match("@"):
            return
        if self.match('"'):
            while self.more() and not self.peek('"'):
                self.pos += 1
            if not self.match('"'):
                raise self.error("expected '\"'")
            return
        if self.match("("):
            if self.match(")"):
                return
            self.union()
            if not self.match(")"):
                raise self.error("expected ')'")
            return
        if self.match("<"):
            self.interval()
            return
        if self.match("\\"):
            if self.peek(_PREDEFINED_CLASSES):
                self.pos += 1
                return
            self.invalid_escape()
            self.pos -= 1
        _ = self.char_exp()

    def interval(self) -> None:
        """'<' n '-' m '>'; Elasticsearch registers no named automata, so '<name>' is an error."""
        start = self.pos
        while self.more() and not self.peek(">"):
            self.pos += 1
        if not self.match(">"):
            raise self.error("expected '>'")
        low, sep, high = self.s[start : self.pos - 1].partition("-")
        if not (sep and low.isdecimal() and high.isdecimal() and max(int(low), int(high)) <= _JAVA_INT_MAX):
            raise LuceneRegexError(f"invalid interval or unknown automaton at position {start - 1}")

    def char_exp(self) -> str:
        """charexp ::= '\\'? <char>."""
        _ = self.match("\\")
        return self.next()


def check_lucene_regexp(pattern: str) -> None:
    """Raise ``LuceneRegexError`` if Elasticsearch would reject ``pattern``."""
    _Parser(pattern).parse()


def validate_lucene_regexps(patterns: Iterable[str]) -> None:
    """Raise ``LuceneRegexError`` naming the first pattern Elasticsearch would reject."""
    for pattern in patterns:
        try:
            check_lucene_regexp(pattern)
        except LuceneRegexError as exc:
            raise LuceneRegexError(
                f"Invalid regex {pattern!r}: {exc}. Elasticsearch parses EQL `regex` and ES|QL `RLIKE` "
                "patterns as Lucene RegExp, not Python `re`."
            ) from exc
