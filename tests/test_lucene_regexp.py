# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

"""Tests for the offline Lucene RegExp syntax check."""

from copy import deepcopy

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
    "[]": False,
    "]": True,
    "a{1,3}": True,
    "a{3,1}": False,
    "a{}": False,
    "a{2": False,
    "*abc": True,
    "(ab": False,
    "ab)": False,
    "()a": True,
    "|a": True,
    "a|": False,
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


def test_eql_rule_with_invalid_regex_fails_validation() -> None:
    path = get_path(["rules", "linux", "defense_evasion_linux_log_file_overwrite_via_shell.toml"])
    rule = load_rule_contents(path)[0]
    _ = RuleCollection().load_dict(deepcopy(rule))

    rule["rule"]["query"] = rule["rule"]["query"].replace(r"0-9_.\-]", "0-9_.-]")
    with pytest.raises(LuceneRegexError, match="position 74"):
        _ = RuleCollection().load_dict(rule)


def test_esql_rule_with_invalid_rlike_fails_validation() -> None:
    path = get_path(["tests", "data", "command_control_dummy_production_rule.toml"])
    rule = load_rule_contents(path)[0]
    rule["metadata"]["integration"] = ["aws"]
    query = """
    from logs-aws.cloudtrail* metadata _id, _version, _index
    | where event.dataset == "aws.cloudtrail" and user_agent.original rlike \"\"\".*[a-z_.{}]+.*\"\"\"
    | keep user_agent.original, _id, _version, _index
    """
    rule["rule"]["query"] = query.format(r"\-")
    _ = RuleCollection().load_dict(deepcopy(rule))

    rule["rule"]["query"] = query.format("-")
    with pytest.raises(LuceneRegexError, match=r"expected '\]'"):
        _ = RuleCollection().load_dict(rule)
