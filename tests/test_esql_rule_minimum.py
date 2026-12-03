# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

"""Rule minima survive loading and serialization on older release branches."""

import unittest
from copy import deepcopy
from unittest.mock import patch

import pytest

from detection_rules.esql_errors import EsqlSyntaxError
from detection_rules.rule import esql_parse_stack_version
from detection_rules.rule_loader import RuleCollection
from detection_rules.utils import get_path, load_rule_contents
from hunting.definitions import Hunt


class TestEsqlRuleMinimum(unittest.TestCase):
    """Versioned rule loading and unversioned hunt validation."""

    def test_newer_rule_minimum_is_used_for_loading_and_api_validation(self) -> None:
        source = load_rule_contents(get_path(["tests", "data", "command_control_dummy_production_rule.toml"]))[0]
        rule = deepcopy(source)
        rule["metadata"]["min_stack_version"] = "9.4.0"
        rule["metadata"]["min_stack_comments"] = "Requires FORK support."
        rule["rule"]["query"] = """
        FROM logs-aws.cloudtrail* METADATA _id, _index, _version
        | FORK (WHERE true) (WHERE false)
        | KEEP _id, _index, _version
        """
        with patch("detection_rules.rule.load_current_package_version", return_value="8.19.0"):
            loaded = RuleCollection().load_dict(rule)
            assert loaded.contents.to_api_format()["query"] == rule["rule"]["query"]
            assert esql_parse_stack_version() == "8.19.0"

            # Metadata policy and API extraction must also use the rule minimum
            # when a rule explicitly opts out of schema validation.
            rule["metadata"]["query_schema_validation"] = False
            loaded = RuleCollection().load_dict(rule)
            assert loaded.contents.to_api_format()["query"] == rule["rule"]["query"]
            rule["metadata"]["query_schema_validation"] = True

            # A previous load must not let the same syntax leak into an older rule.
            rule["metadata"]["min_stack_version"] = "8.19.0"
            with pytest.raises(EsqlSyntaxError):
                RuleCollection().load_dict(rule)
            assert esql_parse_stack_version() == "8.19.0"

            rule["metadata"]["min_stack_version"] = "9.4.0"
            rule["rule"]["query"] = "FROM logs-aws.cloudtrail* | WHERE"
            with pytest.raises(EsqlSyntaxError):
                RuleCollection().load_dict(rule)
            assert esql_parse_stack_version() == "8.19.0"

    def test_unversioned_hunt_does_not_inherit_release_package_floor(self) -> None:
        with patch("detection_rules.config.load_current_package_version", return_value="8.19.0"):
            Hunt(
                author="Elastic",
                description="Hunts are not tied to a rule-package version.",
                integration=["endpoint"],
                uuid="00000000-0000-0000-0000-000000000003",
                name="Unversioned hunt",
                language=["ES|QL"],
                license="Elastic License v2",
                query=['FROM logs-* | EVAL parsed = JSON_EXTRACT(message, "key") | KEEP parsed'],
            )
