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
since Lucene 10.2 (stack 9.1) an escaped character inside a class can no longer start a range.
``[\\.-]`` is therefore an unterminated class before 10.2 and three literals after it, while
``[\\+--]`` is the reverse. A pattern is checked against both readings and has to parse under
each, so a rule that passes runs on every supported stack.

The parser is derived from ``RegExp.java`` in Apache Lucene (tags ``releases/lucene/9.12.2`` and
``releases/lucene/10.3.2``), which is based on dk.brics.automaton, Copyright (c) 2001-2009
Anders Moeller, and distributed under a BSD license. See NOTICE.txt.
"""

import unicodedata
from collections.abc import Iterable

_BMP_MAX = 0xFFFF
_DIGITS = "0123456789"
_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_PREDEFINED_CLASSES = "dDwWsS"
_JAVA_INT_MAX = 2**31 - 1
_BEFORE_LUCENE_10_2 = "Lucene before 10.2: stacks 8.19 and 9.0"
_SINCE_LUCENE_10_2 = "Lucene 10.2 and later: stack 9.1 and later"


class LuceneRegexError(ValueError):
    """Raised when Elasticsearch would reject a pattern as an invalid Lucene regex."""


def _java_int(text: str) -> int | None:
    """Convert like Java's ``Integer.parseInt``; ``None`` where Java raises ``NumberFormatException``.

    Java takes an optional leading '+', any decimal digit in the Basic Multilingual Plane (it reads UTF-16
    units, so digits above U+FFFF are not digits to it) and leading zeros, and overflows above 2^31 - 1.
    A leading '-' never gets here: in an interval it is the separator.
    """
    digits = text.removeprefix("+")
    if not digits or not all(ord(c) <= _BMP_MAX and c.isdecimal() for c in digits):
        return None
    significant = "".join(str(unicodedata.decimal(c)) for c in digits).lstrip("0")
    if len(significant) > len(str(_JAVA_INT_MAX)):
        return None
    value = int(significant or "0")
    return value if value <= _JAVA_INT_MAX else None


class _Parser:
    """Port of the ``RegExp`` grammar from Lucene's ``RegExp.java``."""

    def __init__(self, pattern: str, escape_starts_range: bool) -> None:
        self.s = pattern
        self.pos = 0
        # Before Lucene 10.2 an escaped character in a class can start a range: `[\.-z]` is '.' to 'z'.
        self.escape_starts_range = escape_starts_range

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
        value = _java_int(text)
        if value is None:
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
            if not self.match("}"):
                raise self.error("expected '}'")
            if high < low:
                raise LuceneRegexError(f"invalid repetition range(out of order): {low}..{high}")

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
            if not (self.match("\\") and self.class_escape()):
                start = self.char_exp()
                if self.match("-"):
                    end = self.char_exp()
                    if ord(start) > ord(end):
                        raise LuceneRegexError(f"invalid range: from ({ord(start)}) cannot be > to ({ord(end)})")
            if not (self.more() and not self.peek("]")):
                break

    def class_escape(self) -> bool:
        """Consume what follows a '\\' in a class; return False if it is a character that can start a range."""
        if self.peek(_PREDEFINED_CLASSES + "\\"):
            # \d, \w, ... or a literal backslash; neither can start a range.
            self.pos += 1
            return True
        self.invalid_escape()
        if self.escape_starts_range:
            return False
        _ = self.next()  # since Lucene 10.2 an escaped character is always a single literal
        return True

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
        name = self.s[start : self.pos - 1]
        low, sep, high = name.partition("-")
        if not sep:
            raise LuceneRegexError(f"'{name}' not found")
        if _java_int(low) is None or _java_int(high) is None:
            raise LuceneRegexError(f"interval syntax error at position {self.pos - 1}")

    def char_exp(self) -> str:
        """charexp ::= '\\'? <char>."""
        _ = self.match("\\")
        return self.next()


def _parse_error(pattern: str, escape_starts_range: bool) -> str | None:
    """Return the error one Lucene generation raises for ``pattern``, or ``None`` if it parses."""
    try:
        _Parser(pattern, escape_starts_range).parse()
    except LuceneRegexError as exc:
        return str(exc)
    except RecursionError:
        return "groups are nested too deeply for the offline check"
    return None


def check_lucene_regexp(pattern: str) -> None:
    """Raise ``LuceneRegexError`` if any supported Elasticsearch version would reject ``pattern``."""
    before = _parse_error(pattern, escape_starts_range=True)
    since = _parse_error(pattern, escape_starts_range=False)
    if before and since:
        raise LuceneRegexError(before)
    if before:
        raise LuceneRegexError(f"{before} ({_BEFORE_LUCENE_10_2})")
    if since:
        raise LuceneRegexError(f"{since} ({_SINCE_LUCENE_10_2})")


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
