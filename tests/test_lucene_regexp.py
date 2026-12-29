# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

"""Tests for the offline Lucene RegExp syntax check."""

import unittest
from copy import deepcopy
from typing import Any
from unittest import mock

import pytest

from detection_rules import rule_validators
from detection_rules.lucene_regexp import LuceneRegexError, check_lucene_regexp
from detection_rules.rule_loader import RuleCollection
from detection_rules.rule_validators import ESQLValidator
from detection_rules.utils import get_path, load_rule_contents

from .base import BaseRuleTest
from .test_python_library import mk_metadata, mk_rule

# Each verdict was checked against Elasticsearch with `ROW s = "x" | WHERE s RLIKE """<pattern>"""`
# (ES|QL RLIKE and EQL regex share Lucene's RegExp parser). True means the stack accepted the pattern.
STACK_VERIFIED = {
    # Production failure: '.-]' is a range from '.' to ']', so the class never closes.
    r".*[^>]>[ ]*/var/log/(auth\.log|secure|syslog|messages)([^A-Za-z0-9_.-].*)?": False,
    r".*[^>]>[ ]*/var/log/(auth\.log|secure|syslog|messages)([^A-Za-z0-9_.\-].*)?": True,
    "[.-]": False,
    "[a-]": False,
    "[a-]b": False,
    "[z-a]": False,
    "[-a]": True,
    r"[a\-]": True,
    r"[\-]": True,
    # Inside a class, an escaped backslash is literal and cannot start a range.
    r".*glpat-[A-Za-z0-9_\\-]+.*": True,
    r"[\\-]": True,
    r"[\\a]": True,
    r"[\\\\]": True,
    r"[\\-a]": True,
    r"a\\b": True,
    r"\d+": True,
    r"[\d]": True,
    # A backslash before any letter other than d, D, s, S, w, W is an error, unlike Python `re`.
    r"a\tb": False,
    r"\bfoo\b": False,
    r"[\n\r]+": False,
    "[]": False,
    "]": True,
    "a{1,3}": True,
    "a{3,1}": False,
    "a{}": False,
    "a{2": False,
    "a{99999999999}": False,
    "a{0000000000001}": True,
    "<0000000000001-0000000000005>|a": True,
    # Since Lucene 10.2 an escaped character in a class no longer starts a range, so '--]' does.
    r"[\+--]": False,
    r"[\.-](]": False,
    "*abc": True,
    "(ab": False,
    "ab)": False,
    "()a": True,
    "|a": True,
    "a|": False,
    "(a|)": False,
    "x\\": False,
    # Lucene operators (syntax flags ALL).
    "#": True,
    "@": True,
    "a~b": True,
    "a~": False,
    "a&a": True,
    "a&": False,
    '"abc': False,
    "<1-5>": True,
    "<foo>": False,
    # Interval endpoints go through Java's Integer.parseInt: '+' and any BMP decimal digit are fine,
    # a digit above U+FFFF or a lone sign is not.
    "<+1-+5>": True,
    "<\u0661-\u0665>": True,
    "<\uff11-\uff15>": True,
    "<\U0001d7d9-5>": False,
    "<+-5>": False,
}

# The EQL source command only parses from 9.7, and the release branches package an older stack.
NESTED_EQL_STACK_VERSION = "9.7.0"


class TestLuceneRegexpSyntax(unittest.TestCase):
    """The offline parser against the verdicts and messages of Elasticsearch."""

    def test_matches_elasticsearch(self) -> None:
        """Each stack-verified pattern gets the same verdict offline."""
        for pattern, accepted in STACK_VERIFIED.items():
            with self.subTest(pattern=pattern):
                if accepted:
                    check_lucene_regexp(pattern)
                else:
                    with pytest.raises(LuceneRegexError):
                        check_lucene_regexp(pattern)

    def test_error_message_matches_elasticsearch(self) -> None:
        """An unterminated class reports Lucene's message and position."""
        with pytest.raises(LuceneRegexError, match=r"expected '\]' at position 4"):
            check_lucene_regexp("[.-]")

    def test_invalid_escape_message_matches_elasticsearch(self) -> None:
        """A backslash before a letter reports Lucene's message."""
        with pytest.raises(LuceneRegexError, match=r"invalid character class \\116"):
            check_lucene_regexp(r"a\tb")

    def test_pattern_must_parse_on_every_supported_lucene(self) -> None:
        """A pattern only one Lucene generation accepts is rejected, naming the other generation."""
        # Lucene 10.2+ (stack 9.1+) accepts this pattern; Lucene 9.12 and 10.1 (stacks 8.19 and 9.0) read
        # '\.-]' as a range and reject it (from the Lucene source; only 9.x was run live).
        with pytest.raises(LuceneRegexError, match=r"expected '\]' at position 5 \(Lucene before 10\.2"):
            check_lucene_regexp(r"[\.-]")

        # The reverse: valid before Lucene 10.2, rejected on the 9.x stack it was run on.
        with pytest.raises(LuceneRegexError, match=r"expected '\]' at position 6 \(Lucene 10\.2 and later"):
            check_lucene_regexp(r"[\+--]")

    def test_numbers_follow_java_integer_parsing(self) -> None:
        """Java reads leading zeros and overflows above 2^31 - 1; neither may surface as a plain ValueError."""
        check_lucene_regexp("a{" + "0" * 5000 + "1}")
        check_lucene_regexp("a{2147483647}")
        check_lucene_regexp("<" + "\u0660" * 5000 + "\u0661-5>")
        for pattern in ("a{2147483648}", "a{" + "9" * 5000 + "}", "<1-" + "9" * 5000 + ">"):
            with self.subTest(pattern=pattern[:20]), pytest.raises(LuceneRegexError):
                check_lucene_regexp(pattern)

    def test_interval_messages_match_elasticsearch(self) -> None:
        """Bad interval endpoints and unknown named automata report Lucene's messages."""
        with pytest.raises(LuceneRegexError, match="interval syntax error at position 4"):
            check_lucene_regexp("<+-5>")
        with pytest.raises(LuceneRegexError, match="'foo' not found"):
            check_lucene_regexp("<foo>")

    def test_deeply_nested_groups_do_not_overflow_the_stack(self) -> None:
        """Very deep nesting is reported as an error instead of a RecursionError."""
        check_lucene_regexp("(" * 20 + "a" + ")" * 20)
        with pytest.raises(LuceneRegexError, match="nested too deeply"):
            check_lucene_regexp("(" * 5000 + "a" + ")" * 5000)


class TestNestedEQLRegexPatterns(unittest.TestCase):
    """`regex` patterns inside an EQL query nested in ES|QL."""

    NESTED = (
        'process where process.name regex "[a-]"',
        # Needs the stack's EQL features to parse at all.
        'sequence by host.id [process where process.name regex "[a-]"] with runs=2 [file where true]',
        # Folded away, with its regex, if the EQL optimizer runs.
        'process where "abc" regex "[a-]"',
    )

    def test_regex_in_nested_eql_is_checked(self) -> None:
        """The pattern of a nested `regex` comparison is collected for the check."""
        for nested in self.NESTED:
            query = f'EQL logs-endpoint.events.process-* """{nested} """ | KEEP host.name'
            with (
                self.subTest(nested=nested),
                mock.patch.object(
                    rule_validators, "load_current_package_version", return_value=NESTED_EQL_STACK_VERSION
                ),
            ):
                assert set(ESQLValidator(query).regex_patterns) == {"[a-]"}


class TestRuleRegexValidation(BaseRuleTest):
    """Rules with an invalid `regex` / `RLIKE` pattern fail to load."""

    EQL_QUERY = 'process where host.os.type == "windows" and process.command_line regex """.*[a-z_.{}]+.*"""'
    ESQL_QUERY = """
    from logs-aws.cloudtrail* metadata _id, _version, _index
    | where event.dataset == "aws.cloudtrail" and user_agent.original rlike \"\"\".*[a-z_.{}]+.*\"\"\"
    | keep user_agent.original, _id, _version, _index
    """

    @classmethod
    def build_eql_rule(cls, dash: str) -> dict[str, Any]:
        """Build an EQL rule whose character class ends with `dash`."""
        return {
            "metadata": mk_metadata(["endpoint"]),
            "rule": mk_rule(
                name="Fake Test Rule",
                rule_id="4fffae5d-8b7d-4e48-88b1-979ed42fd9a3",
                description="Test Rule.",
                risk_score=47,
                query=cls.EQL_QUERY.format(dash),
            ),
        }

    @classmethod
    def build_esql_rule(cls, dash: str) -> dict[str, Any]:
        """Build an ES|QL rule whose character class ends with `dash`."""
        file_path = get_path(["tests", "data", "command_control_dummy_production_rule.toml"])
        rule = deepcopy(load_rule_contents(file_path))[0]
        rule["metadata"]["integration"] = ["aws"]
        rule["rule"]["query"] = cls.ESQL_QUERY.format(dash)
        return rule

    def test_rule_with_invalid_regex_fails_validation(self) -> None:
        """An unescaped trailing dash fails the load; the escaped form passes."""
        for build_rule in (self.build_eql_rule, self.build_esql_rule):
            with self.subTest(rule=build_rule.__name__):
                _ = RuleCollection().load_dict(build_rule(r"\-"))

                with pytest.raises(LuceneRegexError, match=r"expected '\]'"):
                    _ = RuleCollection().load_dict(build_rule("-"))

    def test_skipped_query_validation_skips_regex_check(self) -> None:
        """Release tags are loaded with query validation off and can hold patterns that were fixed later."""
        for build_rule in (self.build_eql_rule, self.build_esql_rule):
            with self.subTest(rule=build_rule.__name__):
                rule = build_rule("-")
                rule["metadata"]["query_schema_validation"] = False
                _ = RuleCollection().load_dict(rule)
