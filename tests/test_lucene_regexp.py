# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

"""Tests for the offline Lucene RegExp syntax check."""

from collections.abc import Callable
from typing import Any

import pytest

from detection_rules import rule_validators
from detection_rules.lucene_regexp import LuceneRegexError, check_lucene_regexp
from detection_rules.rule_loader import RuleCollection
from detection_rules.rule_validators import ESQLValidator
from detection_rules.utils import get_path, load_rule_contents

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


@pytest.mark.parametrize(("pattern", "accepted"), STACK_VERIFIED.items())
def test_matches_elasticsearch(pattern: str, accepted: bool) -> None:
    if accepted:
        check_lucene_regexp(pattern)
    else:
        with pytest.raises(LuceneRegexError):
            check_lucene_regexp(pattern)


def test_error_message_matches_elasticsearch() -> None:
    with pytest.raises(LuceneRegexError, match=r"expected '\]' at position 4"):
        check_lucene_regexp("[.-]")


def test_invalid_escape_message_matches_elasticsearch() -> None:
    with pytest.raises(LuceneRegexError, match=r"invalid character class \\116"):
        check_lucene_regexp(r"a\tb")


def test_pattern_must_parse_on_every_supported_lucene() -> None:
    # Lucene 10.2+ (stack 9.1+) accepts this pattern; Lucene 9.12 and 10.1 (stacks 8.19 and 9.0) read
    # '\.-]' as a range and reject it (from the Lucene source; only 9.x was run live).
    with pytest.raises(LuceneRegexError, match=r"expected '\]' at position 5 \(Lucene before 10\.2"):
        check_lucene_regexp(r"[\.-]")

    # The reverse: valid before Lucene 10.2, rejected on the 9.x stack it was run on.
    with pytest.raises(LuceneRegexError, match=r"expected '\]' at position 6 \(Lucene 10\.2 and later"):
        check_lucene_regexp(r"[\+--]")


def test_numbers_follow_java_integer_parsing() -> None:
    # Java reads leading zeros and overflows above 2^31 - 1; neither may surface as a plain ValueError.
    check_lucene_regexp("a{" + "0" * 5000 + "1}")
    check_lucene_regexp("a{2147483647}")
    check_lucene_regexp("<" + "\u0660" * 5000 + "\u0661-5>")
    for pattern in ("a{2147483648}", "a{" + "9" * 5000 + "}", "<1-" + "9" * 5000 + ">"):
        with pytest.raises(LuceneRegexError):
            check_lucene_regexp(pattern)


def test_interval_messages_match_elasticsearch() -> None:
    with pytest.raises(LuceneRegexError, match="interval syntax error at position 4"):
        check_lucene_regexp("<+-5>")
    with pytest.raises(LuceneRegexError, match="'foo' not found"):
        check_lucene_regexp("<foo>")


def test_deeply_nested_groups_do_not_overflow_the_stack() -> None:
    check_lucene_regexp("(" * 20 + "a" + ")" * 20)
    with pytest.raises(LuceneRegexError, match="nested too deeply"):
        check_lucene_regexp("(" * 5000 + "a" + ")" * 5000)


NESTED_EQL_STACK_VERSION = "9.7.0"


@pytest.mark.parametrize(
    "nested",
    [
        'process where process.name regex "[a-]"',
        # Needs the stack's EQL features to parse at all.
        'sequence by host.id [process where process.name regex "[a-]"] with runs=2 [file where true]',
        # Folded away, with its regex, if the EQL optimizer runs.
        'process where "abc" regex "[a-]"',
    ],
)
def test_regex_in_nested_eql_is_checked(nested: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # The EQL source command only parses from 9.7, and the release branches package an older stack.
    monkeypatch.setattr(rule_validators, "load_current_package_version", lambda: NESTED_EQL_STACK_VERSION)
    query = f'EQL logs-endpoint.events.process-* """{nested} """ | KEEP host.name'
    assert set(ESQLValidator(query).regex_patterns) == {"[a-]"}


EQL_QUERY = 'process where host.os.type == "windows" and process.command_line regex """.*[a-z_.{}]+.*"""'
ESQL_QUERY = """
from logs-aws.cloudtrail* metadata _id, _version, _index
| where event.dataset == "aws.cloudtrail" and user_agent.original rlike \"\"\".*[a-z_.{}]+.*\"\"\"
| keep user_agent.original, _id, _version, _index
"""


def _eql_rule(dash: str) -> dict[str, Any]:
    rule = load_rule_contents(get_path(["tests", "data", "command_control_dummy_production_rule.toml"]))[0]
    rule["rule"].update(
        type="eql", language="eql", index=["logs-endpoint.events.process-*"], query=EQL_QUERY.format(dash)
    )
    return rule


def _esql_rule(dash: str) -> dict[str, Any]:
    rule = load_rule_contents(get_path(["tests", "data", "command_control_dummy_production_rule.toml"]))[0]
    rule["metadata"]["integration"] = ["aws"]
    rule["rule"]["query"] = ESQL_QUERY.format(dash)
    return rule


@pytest.mark.parametrize("build_rule", [_eql_rule, _esql_rule])
def test_rule_with_invalid_regex_fails_validation(build_rule: Callable[[str], dict[str, Any]]) -> None:
    _ = RuleCollection().load_dict(build_rule(r"\-"))

    with pytest.raises(LuceneRegexError, match=r"expected '\]'"):
        _ = RuleCollection().load_dict(build_rule("-"))


@pytest.mark.parametrize("build_rule", [_eql_rule, _esql_rule])
def test_skipped_query_validation_skips_regex_check(build_rule: Callable[[str], dict[str, Any]]) -> None:
    # Release tags are loaded with query validation off and can hold patterns that were fixed later.
    rule = build_rule("-")
    rule["metadata"]["query_schema_validation"] = False
    _ = RuleCollection().load_dict(rule)
