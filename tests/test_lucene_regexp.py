# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

"""Tests for the offline Lucene RegExp syntax check."""

from collections.abc import Callable
from typing import Any

import pytest

from detection_rules.lucene_regexp import LuceneRegexError, check_lucene_regexp
from detection_rules.rule_loader import RuleCollection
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


def test_escaped_range_start_follows_oldest_supported_lucene() -> None:
    # Lucene 10.2+ (stack 9.1+) accepts this pattern; Lucene 9.12 and 10.1 (stacks 8.19 and 9.0) read
    # '\.-]' as a range and reject it. The check stays strict so a passing pattern parses on every stack.
    with pytest.raises(LuceneRegexError, match=r"expected '\]' at position 5"):
        check_lucene_regexp(r"[\.-]")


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
