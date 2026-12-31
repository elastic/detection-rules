# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

"""Test that all rules have valid metadata and syntax."""

import os
import re
import unittest
import uuid
from collections import defaultdict
from datetime import UTC, date, datetime
from pathlib import Path
from typing import ClassVar

import eql
import esql
import kql
import pytoml
from marshmallow import ValidationError
from semver import Version

from detection_rules import atlas, attack
from detection_rules.config import load_current_package_version
from detection_rules.integrations import (
    find_latest_compatible_version,
    load_integrations_manifests,
    load_integrations_schemas,
)
from detection_rules.packaging import current_stack_version
from detection_rules.rule import (
    AlertSuppressionMapping,
    EQLRuleData,
    ESQLRuleData,
    QueryRuleData,
    QueryValidator,
    ThresholdAlertSuppression,
    TOMLRuleContents,
)
from detection_rules.rule_loader import FILE_PATTERN, RULES_CONFIG
from detection_rules.rule_validators import ESQLValidator
from detection_rules.schemas import definitions, get_min_supported_stack_version, get_stack_schemas
from detection_rules.utils import INTEGRATION_RULE_DIR, PatchedTemplate, get_path, load_etc_dump, make_git
from detection_rules.version_lock import loaded_version_lock

from .base import BaseRuleTest

PACKAGE_STACK_VERSION = Version.parse(current_stack_version(), optional_minor_and_patch=True)
# Diff against the PR's target branch so PRs into release branches only see their own changes
DIFF_BASE_REF = f"origin/{os.getenv('GITHUB_BASE_REF') or 'main'}"


class TestValidRules(BaseRuleTest):
    """Test that all detection rules load properly without duplicates."""

    def test_schema_and_dupes(self):
        """Ensure that every rule matches the schema and there are no duplicates."""
        self.assertGreaterEqual(len(self.all_rules), 1, "No rules were loaded from rules directory!")

    def test_file_names(self):
        """Test that the file names meet the requirement."""
        file_pattern = FILE_PATTERN

        self.assertIsNone(
            re.match(file_pattern, "NotValidRuleFile.toml"),
            f"Incorrect pattern for verifying rule names: {file_pattern}",
        )
        self.assertIsNone(
            re.match(file_pattern, "still_not_a_valid_file_name.not_json"),
            f"Incorrect pattern for verifying rule names: {file_pattern}",
        )

        for rule in self.all_rules:
            file_name = str(rule.path.name)
            self.assertIsNotNone(re.match(file_pattern, file_name), f"Invalid file name for {rule.path}")

    def test_all_rule_queries_optimized(self):
        """Check standalone KQL and each KQL() expression embedded in ES|QL."""
        failures: list[str] = []
        for rule in self.all_rules:
            data = rule.contents.data
            if data.get("language") == "kuery" and not any(
                item in data.query for item in definitions.QUERY_FIELD_OP_EXCEPTIONS
            ):
                source = data.query
                tree = kql.parse(source, optimize=False, normalize_kql_keywords=RULES_CONFIG.normalize_kql_keywords)
                optimized = tree.optimize(recursive=True)
                if tree != optimized:
                    failures.append(
                        f"{self.rule_str(rule)} Query not optimized for rule\nExpected: {optimized}\nActual: {source}"
                    )
            elif isinstance(data, ESQLRuleData):
                errors = self._esql_kql_optimization_errors(data.ast, rule.contents.get_supported_version())
                failures.extend(f"{self.rule_str(rule)} {error}" for error in errors)

        if failures:
            self.fail("\n".join(failures))

    @staticmethod
    def _esql_kql_optimization_errors(rule_ast: esql.ast.EsqlQuery, min_stack: str) -> list[str]:
        """Check each KQL() argument against the oldest stack supported by the rule."""
        stack_version = Version.parse(min_stack, optional_minor_and_patch=True)
        errors = []
        for nested in esql.find_nested_queries(rule_ast):
            if nested.kind != "kql":
                continue

            source = nested.text
            tree = kql.parse(source, optimize=False, normalize_kql_keywords=True)
            location = "KQL()"
            if nested.line is not None and nested.column is not None:
                location += f" at line {nested.line + 1}, column {nested.column + 1}"

            # The optimizer groups repeated fields, which 8.x cannot parse (elastic/elasticsearch#133737).
            if stack_version < Version(9, 0, 0):
                if any(isinstance(node, (kql.ast.AndValues, kql.ast.OrValues, kql.ast.NotValue)) for node in tree):
                    errors.append(
                        f"{location} uses Boolean operators inside a field value. "
                        f"On {min_stack}, repeat the field (field:a OR field:b) or move NOT before it.\nActual: {source}"
                    )
                continue

            optimized = tree.optimize(recursive=True)
            if tree != optimized:
                errors.append(f"{location} is not optimized.\nExpected: {optimized}\nActual: {source}")
        return errors

    def test_esql_kql_field_grouping_by_stack(self):
        """Only enforce field grouping for rules targeting 9.0 or later."""
        query = """
        FROM logs-*
        | WHERE KQL("event.type:start OR event.type:process_started")
            AND KQL("host.os.type:(linux OR macos)")
        """
        tree = ESQLValidator(query).ast
        for version in ("8.17", "8.19", "8.19.26"):
            with self.subTest(version=version):
                errors = self._esql_kql_optimization_errors(tree, version)
                self.assertEqual(len(errors), 1)
                self.assertIn(version, errors[0])
                self.assertIn("host.os.type:(linux OR macos)", errors[0])

        for version in ("9.0", "9.4", "10.0"):
            with self.subTest(version=version):
                errors = self._esql_kql_optimization_errors(tree, version)
                self.assertEqual(len(errors), 1)
                self.assertIn("Expected: event.type:(", errors[0])
                self.assertIn("event.type:start OR event.type:process_started", errors[0])

    def test_esql_kql_without_min_stack_version(self):
        """Use the oldest supported stack when an ES|QL rule omits min_stack_version."""
        path = get_path(["tests", "data", "command_control_dummy_production_rule.toml"])
        rule = pytoml.loads(path.read_text(encoding="utf-8"))
        rule["metadata"].pop("min_stack_version", None)
        rule["rule"]["query"] = """
        FROM logs-endpoint.events.process-* METADATA _id, _version, _index
        | WHERE KQL("event.type:start OR event.type:process_started")
            AND KQL("host.os.type:(linux OR macos)")
        | KEEP _id, _version, _index
        """
        contents = TOMLRuleContents.from_dict(rule)
        minimum = get_min_supported_stack_version()
        version = contents.get_supported_version()
        self.assertEqual(version, f"{minimum.major}.{minimum.minor}")

        errors = self._esql_kql_optimization_errors(contents.data.ast, version)
        self.assertEqual(len(errors), 1)
        self.assertIn("host.os.type" if minimum.major < 9 else "event.type", errors[0])

    def test_esql_kql_compatibility_before_9_0(self):
        """Check field value syntax before 9.0 without enforcing other optimizations."""
        query = '''
        FROM logs-*
        | WHERE KQL("""process.args:("-l" AND ("JavaScript" OR "javascript"))""")
            AND KQL("""message:"a AND b" """)
            AND KQL("NOT (user.name:alice OR user.name:bob)")
            AND KQL("NOT (NOT event.type:start)")
        '''
        tree = ESQLValidator(query).ast
        errors = self._esql_kql_optimization_errors(tree, "8.19")
        self.assertEqual(len(errors), 1)
        self.assertIn("process.args", errors[0])

    def test_duplicate_file_names(self):
        """Test that no file names are duplicated."""
        name_map = defaultdict(list)

        for rule in self.all_rules:
            name_map[rule.path.name].append(rule.path.name)

        duplicates = {name: paths for name, paths in name_map.items() if len(paths) > 1}
        if duplicates:
            self.fail(f"Found duplicated file names: {duplicates}")

    def test_rule_type_changes(self):
        """Test that a rule type did not change for a locked version"""
        loaded_version_lock.manage_versions(self.rc)

    def test_bbr_validation(self):
        base_fields = {
            "author": ["Elastic"],
            "description": "test description",
            "index": ["filebeat-*", "logs-aws*"],
            "language": "kuery",
            "license": "Elastic License v2",
            "name": "test rule",
            "risk_score": 21,
            "rule_id": str(uuid.uuid4()),
            "severity": "low",
            "type": "query",
            "timestamp_override": "event.ingested",
        }

        def build_rule(query, bbr_type="default", from_field="now-120m", interval="60m"):
            metadata = {
                "creation_date": "1970/01/01",
                "updated_date": "1970/01/01",
                "min_stack_version": load_current_package_version(),
                "integration": ["cloud_defend"],
            }
            data = base_fields.copy()
            data["query"] = query
            data["building_block_type"] = bbr_type
            if from_field:
                data["from"] = from_field
            if interval:
                data["interval"] = interval
            obj = {"metadata": metadata, "rule": data}
            return TOMLRuleContents.from_dict(obj)

        query = """
            event.dataset:aws.cloudtrail and event.outcome:success
        """

        build_rule(query=query)

        with self.assertRaises(ValidationError):
            build_rule(query=query, bbr_type="invalid")

        with self.assertRaises(ValidationError):
            build_rule(query=query, from_field="now-10m", interval="10m")

    def test_max_signals_note(self):
        """Ensure the max_signals note is present when max_signals > 1000."""
        max_signal_standard_setup = (
            "For information on troubleshooting the maximum alerts warning "
            "please refer to this [guide]"
            "(https://www.elastic.co/guide/en/security/current/alerts-ui-monitor.html#troubleshoot-max-alerts)."
        )
        for rule in self.all_rules:
            if rule.contents.data.max_signals and rule.contents.data.max_signals > 1000:
                error_message = f"{self.rule_str(rule)} max_signals cannot exceed 1000."
                self.fail(f"{self.rule_str(rule)} max_signals cannot exceed 1000.")
            if rule.contents.data.max_signals and rule.contents.data.max_signals == 1000:
                error_message = f"{self.rule_str(rule)} note required for max_signals == 1000"
                self.assertIsNotNone(rule.contents.data.setup, error_message)
                if max_signal_standard_setup not in rule.contents.data.setup:
                    self.fail(
                        f"{self.rule_str(rule)} expected max_signals note missing\n\n"
                        f"Expected: {max_signal_standard_setup}\n\n"
                        f"Actual: {rule.contents.data.setup}"
                    )

    def test_from_filed_value(self):
        """Add "from" Field Validation for All Rules"""
        failures = []
        valid_format = re.compile(r"^now-\d+[yMwdhHms]$")
        for rule in self.all_rules:
            from_field = rule.contents.data.get("from_")
            if from_field and not valid_format.match(from_field):
                err_msg = f"{self.rule_str(rule)} has invalid value {from_field}"
                failures.append(err_msg)
        if failures:
            fail_msg = """
            The following rules have invalid 'from' filed value \n
            """
            self.fail(fail_msg + "\n".join(failures))

    def test_index_or_data_view_id_present(self):
        """Ensure that either 'index' or 'data_view_id' is present for prebuilt rules."""
        failures = []
        machine_learning_packages = [val.lower() for val in definitions.MACHINE_LEARNING_PACKAGES]
        for rule in self.all_rules:
            rule_type = rule.contents.data.get("language")
            rule_integrations = rule.contents.metadata.get("integration") or []
            if rule_type == "esql":
                continue  # the index is part of the query and would be validated in the query
            if rule.contents.data.type == "machine_learning" or rule_integrations in machine_learning_packages:
                continue  # Skip all rules of machine learning type or rules that are part of machine learning packages
            if rule.contents.data.type == "threat_match":
                continue  # Skip all rules of threat_match type
            index = rule.contents.data.get("index")
            data_view_id = rule.contents.data.get("data_view_id")
            if index is None and data_view_id is None:
                err_msg = f"{self.rule_str(rule)} does not have either index or data_view_id"
                failures.append(err_msg)
        if failures:
            fail_msg = """
            The following prebuilt rules do not have either 'index' or 'data_view_id' \n
            """
            self.fail(fail_msg + "\n".join(failures))


class TestThreatMappings(BaseRuleTest):
    """Test threat mapping data for rules."""

    def test_technique_deprecations(self):
        """Check for use of any ATT&CK techniques that have been deprecated."""
        replacement_map = attack.load_techniques_redirect()
        revoked = list(attack.revoked)
        deprecated = list(attack.deprecated)

        for rule in self.all_rules:
            revoked_techniques = {}
            threat_mapping = rule.contents.data.threat

            if threat_mapping:
                for entry in threat_mapping:
                    for technique in entry.technique or []:
                        if technique.id in revoked + deprecated:
                            revoked_techniques[technique.id] = replacement_map.get(
                                technique.id, "DEPRECATED - DO NOT USE"
                            )

            if revoked_techniques:
                old_new_mapping = "\n".join(f"Actual: {k} -> Expected {v}" for k, v in revoked_techniques.items())
                self.fail(f"{self.rule_str(rule)} Using deprecated ATT&CK techniques: \n{old_new_mapping}")

    def _get_framework_module(self, framework: str, rule) -> tuple:
        """Get the framework module and name for the given framework."""
        if framework == "MITRE ATLAS":
            return atlas, "ATLAS"
        if framework == "MITRE ATT&CK":
            return attack, "ATT&CK"
        self.fail(f"Unknown framework '{framework}' for rule: {self.rule_str(rule)}")
        return None, None  # unreachable, but needed for type checking

    def _validate_tactic(self, framework_module, framework_name: str, tactic, rule, *, context: str = ""):
        """Validate tactic mapping and reference."""
        # Validate techniques are under the correct tactic
        if tactic.name not in framework_module.matrix:
            self.fail(f"Unknown {framework_name} tactic '{tactic.name}' for rule: {self.rule_str(rule)}{context}")

        # Validate tactic ID mapping
        expected_tactic = framework_module.tactics_map.get(tactic.name)
        if expected_tactic is None:
            self.fail(
                f"{framework_name} tactic mapping error for rule: {self.rule_str(rule)}{context}\n"
                f"Unknown tactic name: {tactic.name}"
            )
        self.assertEqual(
            expected_tactic,
            tactic.id,
            f"{framework_name} tactic mapping error for rule: {self.rule_str(rule)}{context}\n"
            f"expected:  {expected_tactic} for {tactic.name}\n"
            f"actual: {tactic.id}",
        )

        # Validate tactic reference
        tactic_reference_id = tactic.reference.rstrip("/").split("/")[-1]
        self.assertEqual(
            tactic.id,
            tactic_reference_id,
            f"{framework_name} tactic mapping error for rule: {self.rule_str(rule)}{context}\n"
            f"tactic ID {tactic.id} does not match the reference URL ID "
            f"{tactic.reference}",
        )

    def _validate_technique(self, framework_module, framework_name: str, technique, rule, *, context: str = ""):
        """Validate technique mapping and reference."""
        if technique.id not in framework_module.technique_lookup:
            self.fail(
                f"{framework_name} technique mapping error for rule: {self.rule_str(rule)}{context}\n"
                f"Unknown technique ID: {technique.id}"
            )
        expected_technique = framework_module.technique_lookup[technique.id]["name"]
        self.assertEqual(
            expected_technique,
            technique.name,
            f"{framework_name} technique mapping error for rule: {self.rule_str(rule)}{context}\n"
            f"expected: {expected_technique} for {technique.id}\n"
            f"actual: {technique.name}",
        )

        technique_reference_id = technique.reference.rstrip("/").split("/")[-1]
        self.assertEqual(
            technique.id,
            technique_reference_id,
            f"{framework_name} technique mapping error for rule: {self.rule_str(rule)}{context}\n"
            f"technique ID {technique.id} does not match the reference URL ID "
            f"{technique.reference}",
        )

    def _validate_subtechnique(  # noqa: PLR0913
        self,
        framework_module,
        framework_name: str,
        sub_technique,
        framework: str,
        rule,
        *,
        context: str = "",
    ):
        """Validate sub-technique mapping and reference."""
        if sub_technique.id not in framework_module.technique_lookup:
            self.fail(
                f"{framework_name} sub-technique mapping error for rule: {self.rule_str(rule)}{context}\n"
                f"Unknown sub-technique ID: {sub_technique.id}"
            )
        expected_sub_technique = framework_module.technique_lookup[sub_technique.id]["name"]
        self.assertEqual(
            expected_sub_technique,
            sub_technique.name,
            f"{framework_name} sub-technique mapping error for rule: {self.rule_str(rule)}{context}\n"
            f"expected: {expected_sub_technique} for {sub_technique.id}\n"
            f"actual: {sub_technique.name}",
        )

        # For ATLAS, sub-technique IDs are like AML.T0000.000, so we need to handle differently
        if framework == "MITRE ATLAS":
            # ATLAS sub-technique reference format: https://atlas.mitre.org/techniques/AML.T0000.000/
            sub_technique_reference_id = sub_technique.reference.rstrip("/").split("/")[-1]
        else:
            # ATT&CK sub-technique reference format: https://attack.mitre.org/techniques/T1005/005/
            sub_technique_reference_id = ".".join(sub_technique.reference.rstrip("/").split("/")[-2:])
        self.assertEqual(
            sub_technique.id,
            sub_technique_reference_id,
            f"{framework_name} sub-technique mapping error for rule: {self.rule_str(rule)}{context}\n"
            f"sub-technique ID {sub_technique.id} does not match the reference URL ID "
            f"{sub_technique.reference}",
        )

    def test_tactic_to_technique_correlations(self):
        """Ensure rule threat info is properly related to a single tactic and technique."""
        for rule in self.all_rules:
            threat_mapping = rule.contents.data.threat or []
            if threat_mapping:
                for entry in threat_mapping:
                    framework = entry.framework
                    tactic = entry.tactic
                    techniques = entry.technique or []

                    # ATLAS belongs in threat_mappings (shipped only on 9.6+), not baseline threat.
                    if framework == "MITRE ATLAS":
                        self.fail(
                            f"{self.rule_str(rule)} has MITRE ATLAS in baseline [[rule.threat]]; "
                            "author ATLAS in [[rule.threat_mappings]] instead"
                        )

                    # Select the appropriate framework module
                    framework_module, framework_name = self._get_framework_module(framework, rule)

                    # Validate techniques are under the correct tactic
                    mismatched = [t.id for t in techniques if t.id not in framework_module.matrix[tactic.name]]
                    if mismatched:
                        self.fail(
                            f"mismatched {framework_name} techniques for rule: {self.rule_str(rule)} "
                            f"{', '.join(mismatched)} not under: {tactic.name}"
                        )

                    # Validate tactic
                    self._validate_tactic(framework_module, framework_name, tactic, rule)

                    # Validate techniques
                    for technique in techniques:
                        self._validate_technique(framework_module, framework_name, technique, rule)

                        # Validate sub-techniques
                        sub_techniques = technique.subtechnique or []
                        for sub_technique in sub_techniques:
                            self._validate_subtechnique(
                                framework_module, framework_name, sub_technique, framework, rule
                            )

    def test_duplicated_tactics(self):
        """Check that a tactic is only defined once."""
        for rule in self.all_rules:
            threat_mapping = rule.contents.data.threat
            tactics = [t.tactic.name for t in threat_mapping or []]
            duplicates = sorted({t for t in tactics if tactics.count(t) > 1})

            if duplicates:
                self.fail(
                    f"{self.rule_str(rule)} duplicate tactics defined for {duplicates}. "
                    f"Flatten to a single entry per tactic"
                )

    def test_versioned_threat_mappings_tactic_technique_correlations(self):
        """Validate threat_mappings entries against their declared version's framework data."""
        for rule in self.all_rules:
            threat_mappings = rule.contents.data.threat_mappings
            if not threat_mappings:
                continue
            for versioned_block in threat_mappings:
                framework = versioned_block.framework
                try:
                    if framework == "MITRE ATT&CK":
                        lookups = attack.build_attack_lookups_for_version(versioned_block.version)
                    elif framework == "MITRE ATLAS":
                        lookups = atlas.build_atlas_lookups_for_version(versioned_block.version)
                    else:
                        continue
                except FileNotFoundError:
                    continue  # no local data for this version; validation skipped
                self._assert_versioned_block(rule, versioned_block, lookups)

    def _assert_versioned_block(self, rule, versioned_block, lookups) -> None:
        """Validate one versioned threat_mappings block against that version's framework data."""
        framework = versioned_block.framework
        _, framework_name = self._get_framework_module(framework, rule)
        context = f" [threat_mappings {framework} v{versioned_block.version}]"

        for entry in versioned_block.threat:
            tactic = entry.tactic
            techniques = entry.technique or []

            # Validate techniques are under the correct tactic
            mismatched = [t.id for t in techniques if t.id not in lookups.matrix.get(tactic.name, [])]
            if mismatched:
                self.fail(
                    f"mismatched {framework_name} techniques for rule: {self.rule_str(rule)}{context} "
                    f"{', '.join(mismatched)} not under: {tactic.name}"
                )

            # Validate tactic, techniques, and sub-techniques against the versioned lookups. The lookups
            # object exposes the same matrix/tactics_map/technique_lookup surface as the framework module,
            # so the baseline validators (including reference URL checks) apply unchanged.
            self._validate_tactic(lookups, framework_name, tactic, rule, context=context)

            for technique in techniques:
                self._validate_technique(lookups, framework_name, technique, rule, context=context)

                for sub_technique in technique.subtechnique or []:
                    self._validate_subtechnique(
                        lookups, framework_name, sub_technique, framework, rule, context=context
                    )

    def test_versioned_threat_mappings_deprecations(self):
        """Check that threat_mappings entries don't use techniques deprecated in their declared version."""
        for rule in self.all_rules:
            threat_mappings = rule.contents.data.threat_mappings
            if not threat_mappings:
                continue
            for versioned_block in threat_mappings:
                if versioned_block.framework != "MITRE ATT&CK":
                    continue
                try:
                    lookups = attack.build_attack_lookups_for_version(versioned_block.version)
                except FileNotFoundError:
                    continue

                bad: dict[str, str] = {}
                for entry in versioned_block.threat:
                    for technique in entry.technique or []:
                        if technique.id in lookups.revoked or technique.id in lookups.deprecated:
                            bad[technique.id] = f"revoked/deprecated in ATT&CK v{versioned_block.version}"
                        for sub in technique.subtechnique or []:
                            if sub.id in lookups.revoked or sub.id in lookups.deprecated:
                                bad[sub.id] = f"revoked/deprecated in ATT&CK v{versioned_block.version}"

                if bad:
                    self.fail(
                        f"{self.rule_str(rule)} threat_mappings v{versioned_block.version} "
                        f"uses deprecated/revoked techniques: " + ", ".join(f"{k} ({v})" for k, v in bad.items())
                    )


@unittest.skipIf(os.environ.get("DR_BYPASS_TAGS_VALIDATION") is not None, "Skipping tag validation")
class TestRuleTags(BaseRuleTest):
    """Test tags data for rules."""

    def test_casing_and_spacing(self):
        """Ensure consistent and expected casing for controlled tags."""

        expected_case = {t.casefold(): t for t in definitions.EXPECTED_RULE_TAGS}

        for rule in self.all_rules:
            rule_tags = rule.contents.data.tags

            if rule_tags:
                invalid_tags = {
                    t: expected_case[t.casefold()]
                    for t in rule_tags
                    if t.casefold() in list(expected_case) and t != expected_case[t.casefold()]
                }

                if invalid_tags:
                    error_msg = f"{self.rule_str(rule)} Invalid casing for expected tags\n"
                    error_msg += f"Actual tags: {', '.join(invalid_tags)}\n"
                    error_msg += f"Expected tags: {', '.join(invalid_tags.values())}"
                    self.fail(error_msg)

    def test_required_tags(self):
        """Test that expected tags are present within rules."""

        required_tags_map = {
            "logs-endpoint.events.*": {"all": ["Domain: Endpoint", "Data Source: Elastic Defend"]},
            "endgame-*": {"all": ["Data Source: Elastic Endgame"]},
            "logs-aws*": {"all": ["Data Source: AWS", "Data Source: Amazon Web Services", "Domain: Cloud"]},
            "logs-azure*": {"all": ["Data Source: Azure", "Domain: Cloud"]},
            "logs-o365*": {"all": ["Data Source: Microsoft 365", "Domain: Cloud"]},
            "logs-okta*": {"all": ["Data Source: Okta"]},
            "logs-gcp*": {"all": ["Data Source: Google Cloud Platform", "Data Source: GCP", "Domain: Cloud"]},
            "logs-google_workspace*": {"all": ["Data Source: Google Workspace", "Domain: Cloud"]},
            "logs-cloud_defend.alerts-*": {"all": ["Data Source: Elastic Defend for Containers", "Domain: Containers"]},
            "logs-cloud_defend*": {"all": ["Data Source: Elastic Defend for Containers", "Domain: Containers"]},
            "logs-kubernetes.*": {"all": ["Data Source: Kubernetes"]},
            "apm-*-transaction*": {"all": ["Data Source: APM"]},
            "traces-apm*": {"all": ["Data Source: APM"]},
            ".alerts-security.*": {"all": ["Rule Type: Higher-Order Rule"]},
            "logs-cyberarkpas.audit*": {"all": ["Data Source: CyberArk PAS"]},
            "logs-endpoint.alerts-*": {"all": ["Data Source: Elastic Defend"]},
            "logs-windows.sysmon_operational-*": {"all": ["Data Source: Sysmon"]},
            "logs-windows.powershell*": {"all": ["Data Source: PowerShell Logs"]},
            "logs-system.security*": {"all": ["Data Source: Windows Security Event Logs"]},
            "logs-system.forwarded*": {"all": ["Data Source: Windows Security Event Logs"]},
            "logs-system.system*": {"all": ["Data Source: Windows System Event Logs"]},
            "logs-sentinel_one_cloud_funnel.*": {"all": ["Data Source: SentinelOne"]},
            "logs-fim.event-*": {"all": ["Data Source: File Integrity Monitoring"]},
            "logs-m365_defender.event-*": {"all": ["Data Source: Microsoft Defender XDR"]},
            "logs-crowdstrike.fdr*": {"all": ["Data Source: Crowdstrike"]},
        }

        for rule in self.all_rules:
            rule_tags = rule.contents.data.tags
            error_msg = f"{self.rule_str(rule)} Missing tags:\nActual tags: {', '.join(rule_tags)}"

            consolidated_optional_tags = []
            is_missing_any_tags = False
            missing_required_tags = set()

            if isinstance(rule.contents.data, QueryRuleData):
                for index in rule.contents.data.get("index") or []:
                    expected_tags = required_tags_map.get(index, {})
                    expected_all = expected_tags.get("all", [])
                    expected_any = expected_tags.get("any", [])

                    existing_any_tags = [t for t in rule_tags if t in expected_any]
                    if expected_any:
                        # consolidate optional any tags which are not in use
                        consolidated_optional_tags.extend(t for t in expected_any if t not in existing_any_tags)

                    missing_required_tags.update(set(expected_all).difference(set(rule_tags)))
                    is_missing_any_tags = expected_any and not set(expected_any) & set(existing_any_tags)

            consolidated_optional_tags = [t for t in consolidated_optional_tags if t not in missing_required_tags]
            error_msg += f"\nMissing all of: {', '.join(missing_required_tags)}" if missing_required_tags else ""
            error_msg += f"\nMissing any of: {', '.join(consolidated_optional_tags)}" if is_missing_any_tags else ""

            if missing_required_tags or is_missing_any_tags:
                self.fail(error_msg)

    def test_bbr_tags(self):
        """Test that "Rule Type: BBR" tag is present for all BBR rules."""
        invalid_bbr_rules = [
            self.rule_str(rule) for rule in self.bbr if "Rule Type: BBR" not in rule.contents.data.tags
        ]
        if invalid_bbr_rules:
            error_rules = "\n".join(invalid_bbr_rules)
            self.fail(f"The following building block rule(s) have missing tag: Rule Type: BBR:\n{error_rules}")

    def test_primary_tactic_as_tag(self):
        """Test that the primary tactic is present as a tag."""
        from detection_rules.attack import tactics

        invalid = []
        tactics = set(tactics)

        for rule in self.all_rules:
            rule_tags = rule.contents.data.tags

            if "Continuous Monitoring" in rule_tags or rule.contents.data.type == "machine_learning":
                continue

            threat = rule.contents.data.threat
            if threat:
                missing = []
                threat_tactic_names = [e.tactic.name for e in threat]

                # Accept a primary-tactic tag matching the baseline or any versioned (e.g. v19)
                # threat_mappings tactic name, since renamed tactics (e.g. Stealth) are still valid.
                primary_tactic_candidates = {
                    f"Tactic: {name}" for name in rule.contents.data.get_primary_tactic_names()
                }

                # missing primary tactic
                if not primary_tactic_candidates.intersection(rule.contents.data.tags):
                    missing.append(" | ".join(sorted(primary_tactic_candidates)))

                # listed tactic that is not in threat mapping
                tag_tactics = set(rule_tags).intersection(tactics)
                missing_from_threat = list(tag_tactics.difference(threat_tactic_names))

                if missing or missing_from_threat:
                    err_msg = self.rule_str(rule)
                    if missing:
                        err_msg += f"\n    expected one of: {missing}"
                    if missing_from_threat:
                        err_msg += f"\n    unexpected (or missing from threat mapping): {missing_from_threat}"

                    invalid.append(err_msg)

        if invalid:
            err_msg = "\n".join(invalid)
            self.fail(f"Rules with misaligned tags and tactics:\n{err_msg}")

    def test_os_tags(self):
        """Test that OS tags are present within rules."""
        required_tags_map = {"linux": "OS: Linux", "macos": "OS: macOS", "windows": "OS: Windows"}
        invalid = []
        for rule in self.all_rules:
            dir_name = rule.path.parent.name
            # if directory name is linux, macos, or windows, ensure the rule has the corresponding tag
            if dir_name in ["linux", "macos", "windows"] and required_tags_map[dir_name] not in rule.contents.data.tags:
                err_msg = self.rule_str(rule)
                err_msg += f"\n    expected: {required_tags_map[dir_name]}"
                invalid.append(err_msg)

        if invalid:
            err_msg = "\n".join(invalid)
            self.fail(f"Rules with missing OS tags:\n{err_msg}")

    def test_ml_rule_type_tags(self):
        """Test that ML rule type tags are present within rules."""
        invalid = []

        for rule in self.all_rules:
            rule_tags = rule.contents.data.tags

            if rule.contents.data.type == "machine_learning":
                if "Rule Type: Machine Learning" not in rule_tags:
                    err_msg = self.rule_str(rule)
                    err_msg += "\n    expected: Rule Type: Machine Learning"
                    invalid.append(err_msg)
                if "Rule Type: ML" not in rule_tags:
                    err_msg = self.rule_str(rule)
                    err_msg += "\n    expected: Rule Type: ML"
                    invalid.append(err_msg)

        if invalid:
            err_msg = "\n".join(invalid)
            self.fail(f"Rules with misaligned ML rule type tags:\n{err_msg}")

    def test_investigation_guide_tag(self):
        """Test that investigation guide tags are present within rules."""
        invalid = []
        for rule in self.all_rules:
            note = rule.contents.data.get("note")
            if note is not None:
                results = re.search(r"Investigating", note, re.M)
                # check if investigation guide tag is present
                if results and "Resources: Investigation Guide" not in rule.contents.data.tags:
                    err_msg = self.rule_str(rule)
                    err_msg += "\n    expected: Resources: Investigation Guide"
                    invalid.append(err_msg)
        if invalid:
            err_msg = "\n".join(invalid)
            self.fail(f"Rules with missing Investigation tag:\n{err_msg}")

    def test_llm_completion_tag(self):
        """Test that Resources: LLM is present on rules that use ES|QL COMPLETION."""
        invalid = []
        completion_re = re.compile(r"\|\s*COMPLETION\b", re.IGNORECASE)

        for rule in self.all_rules:
            query = rule.contents.data.get("query") or ""
            if not completion_re.search(query):
                continue
            if "Resources: LLM" not in (rule.contents.data.tags or []):
                err_msg = self.rule_str(rule)
                err_msg += "\n    expected: Resources: LLM (ES|QL COMPLETION incurs token cost)"
                invalid.append(err_msg)

        if invalid:
            err_msg = "\n".join(invalid)
            self.fail(f"Rules with ES|QL COMPLETION missing Resources: LLM tag:\n{err_msg}")

    def test_resources_llm_only_on_completion(self):
        """Resources: LLM is the user-visible COMPLETION label; do not use it elsewhere."""
        invalid = []
        completion_re = re.compile(r"\|\s*COMPLETION\b", re.IGNORECASE)
        for rule in self.all_rules:
            tags = rule.contents.data.tags or []
            if "Resources: LLM" not in tags:
                continue
            query = rule.contents.data.get("query") or ""
            if not completion_re.search(query):
                invalid.append(self.rule_str(rule))
        if invalid:
            self.fail("Resources: LLM is only for rules whose query uses ES|QL COMPLETION:\n" + "\n".join(invalid))

    def test_genai_rules_have_mitre_atlas_tags(self):
        """Domain: GenAI detections carry an ATLAS technique tag or a tactic-only mapping.

        A GenAI-domain rule may also use ES|QL COMPLETION (Resources: LLM is checked separately).
        A tactic-only `threat_mappings` entry is enough when ATLAS has no technique yet.
        """
        invalid = []
        for rule in self.all_rules:
            tags = rule.contents.data.tags or []
            if "Domain: GenAI" not in tags:
                continue
            has_technique_tag = any(tag.startswith("Mitre Atlas:") for tag in tags)
            has_atlas_mapping = any(
                block.framework == "MITRE ATLAS" and block.threat for block in rule.contents.data.threat_mappings or []
            )
            if not has_technique_tag and not has_atlas_mapping:
                invalid.append(f"{self.rule_str(rule)} missing Mitre Atlas tag or threat_mappings tactic")
        if invalid:
            self.fail(
                "Domain: GenAI rules need an ATLAS technique tag or a tactic-only threat_mappings entry:\n"
                + "\n".join(invalid)
            )

    def test_mitre_atlas_tags_match_data(self):
        """Mitre Atlas tags must be real ATLAS technique IDs (not OWASP LLM Top 10 IDs)."""
        invalid = []
        for rule in self.all_rules:
            for tag in rule.contents.data.tags or []:
                if not tag.startswith("Mitre Atlas:"):
                    continue
                raw = tag.split(":", 1)[1].strip()
                tid = atlas.canonical_technique_id(raw)
                if tid not in atlas.technique_lookup:
                    invalid.append(f"{self.rule_str(rule)} {tag} (canonical {tid})")
        if invalid:
            self.fail("Rules with unknown Mitre Atlas tags:\n" + "\n".join(invalid))

    def test_tag_prefix(self):
        """Ensure all tags have a prefix from an expected list."""
        invalid = []
        expected_prefixes = {tag.split(":")[0] + ":" for tag in definitions.EXPECTED_RULE_TAGS}
        for rule in self.all_rules:
            rule_tags = rule.contents.data.tags

            invalid.extend(
                [
                    f"{self.rule_str(rule)}-{tag}"
                    for tag in rule_tags
                    if not any(prefix in tag for prefix in expected_prefixes)
                ]
            )
        if invalid:
            self.fail(f"Rules with invalid tags:\n{invalid}")

    def test_no_duplicate_tags(self):
        """Ensure no rules have duplicate tags."""
        invalid = []

        for rule in self.all_rules:
            rule_tags = rule.contents.data.tags
            if len(rule_tags) != len(set(rule_tags)):
                invalid.append(self.rule_str(rule))

        if invalid:
            self.fail(f"Rules with duplicate tags:\n{invalid}")


class TestRuleTimelines(BaseRuleTest):
    """Test timelines in rules are valid."""

    def test_timeline_has_title(self):
        """Ensure rules with timelines have a corresponding title."""
        from detection_rules.schemas.definitions import TIMELINE_TEMPLATES

        for rule in self.all_rules:
            timeline_id = rule.contents.data.timeline_id
            timeline_title = rule.contents.data.timeline_title

            if (timeline_title or timeline_id) and not (timeline_title and timeline_id):
                missing_err = f'{self.rule_str(rule)} timeline "title" and "id" required when timelines are defined'
                self.fail(missing_err)

            if timeline_id:
                unknown_id = f"{self.rule_str(rule)} Unknown timeline_id: {timeline_id}."
                unknown_id += (
                    f" replace with {', '.join(TIMELINE_TEMPLATES)} or update this unit test with acceptable ids"
                )
                self.assertIn(timeline_id, list(TIMELINE_TEMPLATES), unknown_id)

                unknown_title = f"{self.rule_str(rule)} unknown timeline_title: {timeline_title}"
                unknown_title += f" replace with {', '.join(TIMELINE_TEMPLATES.values())}"
                unknown_title += " or update this unit test with acceptable titles"
                self.assertEqual(timeline_title, TIMELINE_TEMPLATES[timeline_id], unknown_title)


class TestRuleFiles(BaseRuleTest):
    """Test the expected file names."""

    def test_rule_file_name_tactic(self):
        """Test to ensure rule files have the primary tactic prepended to the filename."""
        bad_name_rules = []

        for rule in self.all_rules:
            rule_path = rule.path.resolve()
            filename = rule_path.name

            # machine learning jobs should be in rules/ml or rules/integrations/<name>
            if rule.contents.data.type == definitions.MACHINE_LEARNING:
                continue

            threat = rule.contents.data.threat
            authors = rule.contents.data.author

            if threat and "Elastic" in authors:
                # Accept the baseline tactic name or any versioned (e.g. v19) threat_mappings tactic
                # name, so a rule isn't forced to rename its file until it's actually migrated.
                primary_tactics = rule.contents.data.get_primary_tactic_names()
                tactic_strs = [t.lower().replace(" ", "_") for t in primary_tactics]

                if not any(filename.startswith(tactic_str) for tactic_str in tactic_strs):
                    expected = " or ".join(tactic_strs)
                    bad_name_rules.append(f"{rule.id} - {Path(rule.path).name} -> expected: {expected}")

        if bad_name_rules:
            error_msg = "filename does not start with the primary tactic - update the tactic or the rule filename"
            rule_err_str = "\n".join(bad_name_rules)
            self.fail(f"{error_msg}:\n{rule_err_str}")

    def test_bbr_in_correct_dir(self):
        """Ensure that BBR are in the correct directory."""
        for rule in self.bbr:
            # Is the rule a BBR
            self.assertEqual(
                rule.contents.data.building_block_type,
                "default",
                f'{self.rule_str(rule)} should have building_block_type = "default"',
            )

            # Is the rule in the rules_building_block directory
            self.assertEqual(
                rule.path.parent.name,
                "rules_building_block",
                f"{self.rule_str(rule)} should be in the rules_building_block directory",
            )

    def test_non_bbr_in_correct_dir(self):
        """Ensure that non-BBR are not in BBR directory."""
        proper_directory = "rules_building_block"
        for rule in self.all_rules:
            if rule.path.parent.name == "rules_building_block":
                self.assertIn(rule, self.bbr, f"{self.rule_str(rule)} should be in the {proper_directory}")
            else:
                # Is the rule of type BBR and not in the correct directory
                self.assertEqual(
                    rule.contents.data.building_block_type,
                    None,
                    f"{self.rule_str(rule)} should be in {proper_directory}",
                )


class TestRuleMetadata(BaseRuleTest):
    """Test the metadata of rules."""

    def test_updated_date_newer_than_creation(self):
        """Test that the updated_date is newer than the creation date."""
        invalid = []

        for rule in self.all_rules:
            created = rule.contents.metadata.creation_date.split("/")
            updated = rule.contents.metadata.updated_date.split("/")
            if updated < created:
                invalid.append(rule)

        if invalid:
            rules_str = "\n ".join(self.rule_str(r, trailer=None) for r in invalid)
            err_msg = f"The following rules have an updated_date older than the creation_date\n {rules_str}"
            self.fail(err_msg)

    @unittest.skipIf(RULES_CONFIG.bypass_version_lock, "Skipping deprecated version lock check")
    def test_deprecated_rules(self):
        """Test that deprecated rules are properly handled."""
        versions = loaded_version_lock.version_lock
        deprecations = self.rules_config.deprecated_rules
        deprecated_rules = {}
        rules_paths = RULES_CONFIG.rule_dirs

        misplaced_rules = []
        for r in self.all_rules:
            if "rules_building_block" in str(r.path):
                if r.contents.metadata.maturity == "deprecated":
                    misplaced_rules.append(r)
            else:
                for rules_path in rules_paths:
                    if (
                        "_deprecated" in r.path.relative_to(rules_path).parts
                        and r.contents.metadata.maturity != "deprecated"
                    ):
                        misplaced_rules.append(r)
                        break

        misplaced = "\n".join(f"{self.rule_str(r)} {r.contents.metadata.maturity}" for r in misplaced_rules)
        err_str = f"The following rules are stored in _deprecated but are not marked as deprecated:\n{misplaced}"
        self.assertListEqual(misplaced_rules, [], err_str)

        for rule in self.deprecated_rules:
            meta = rule.contents.metadata

            deprecated_rules[rule.id] = rule
            err_msg = (
                f"{self.rule_str(rule)} cannot be deprecated if it has not been version locked. "
                f"Convert to `development` or delete the rule file instead"
            )
            self.assertIn(rule.id, versions, err_msg)

            rule_path = rule.path.relative_to(rules_path)
            err_msg = (
                f"{self.rule_str(rule)} deprecated rules should be stored in "
                f'"{rule_path.parent / "_deprecated"}" folder'
            )
            self.assertEqual("_deprecated", rule_path.parts[-2], err_msg)

            err_msg = f"{self.rule_str(rule)} missing deprecation date"
            self.assertIsNotNone(meta["deprecation_date"], err_msg)

            err_msg = f"{self.rule_str(rule)} deprecation_date and updated_date should match"
            self.assertEqual(meta["deprecation_date"], meta["updated_date"], err_msg)

        for rule_id, entry in deprecations.items():
            # if a rule is deprecated and not backported in order to keep the rule active in older branches, then it
            # will exist in the deprecated_rules.json file and not be in the _deprecated folder - this is expected.
            # However, that should not occur except by exception - the proper way to handle this situation is to
            # "fork" the existing rule by adding a new min_stack_version.
            if PACKAGE_STACK_VERSION < Version.parse(entry["stack_version"], optional_minor_and_patch=True):
                continue

            rule_str = f"{rule_id} - {entry['rule_name']} ->"
            self.assertIn(rule_id, deprecated_rules, f'{rule_str} is logged in "deprecated_rules.json" but is missing')

    @unittest.skipIf(RULES_CONFIG.bypass_version_lock, "Skipping deprecated version lock check")
    def test_newly_deprecated_rules_have_reason(self):
        """Newly deprecated rules must include `deprecated_reason` in [metadata].

        Rules already in `deprecated_rules.json` are grandfathered.
        """
        already_deprecated = set(self.rules_config.deprecated_rules)
        missing: list[str] = []

        for rule in self.deprecated_rules:
            if rule.id in already_deprecated:
                continue
            if not rule.contents.metadata.get("deprecated_reason"):
                missing.append(self.rule_str(rule))

        if missing:
            rules_str = "\n  ".join(missing)
            self.fail(
                "The following newly deprecated rules are missing `deprecated_reason` in "
                "[metadata]. Add a short explanation (e.g. 'Replaced by <rule name>'). This "
                "field is only required for NEW deprecations on this branch; rules already "
                f"tracked in `deprecated_rules.json` are grandfathered.\n  {rules_str}"
            )

    def test_deprecated_rules_modified(self):
        """Test to ensure deprecated rules are not modified."""

        rules_path = get_path(["rules", "_deprecated"])

        # Use git diff to check if the file(s) has been modified in rules/_deprecated directory
        detection_rules_git = make_git()
        result = detection_rules_git("diff", "--diff-filter=M", DIFF_BASE_REF, "--name-only", rules_path)

        # If the output is not empty, then file(s) have changed in the directory
        if result:
            self.fail(f"Deprecated rules {result} has been modified")

    @unittest.skipIf(os.getenv("GITHUB_EVENT_NAME") == "push", "Skipping this test when not running on pull requests.")
    def test_rule_change_has_updated_date(self):
        """Pass when a modified rule bumps updated_date, is already today UTC, or omits it; else fail."""

        rules_path = get_path(["rules"])
        rules_bbr_path = get_path(["rules_building_block"])

        # Use git diff to check if the file(s) has been modified in rules/ rules_build_block/ directories.
        # For now this checks even rules/_deprecated any modification there will fail
        # the test case "test_deprecated_rules_modified", which means an ignore directory
        # is not required as there is a specific test for deprecated rules.

        detection_rules_git = make_git()
        result = detection_rules_git(
            "diff", "--diff-filter=M", DIFF_BASE_REF, "--name-only", rules_path, rules_bbr_path
        )

        # If the output is not empty, then file(s) have changed in the directory(s)
        if result:
            modified_rules = [path for path in result.splitlines() if path.endswith(".toml")]
            failed_rules = []
            today_utc = datetime.now(UTC).date()
            for modified_rule_path in modified_rules:
                diff_output = detection_rules_git("diff", DIFF_BASE_REF, modified_rule_path)
                if re.search(r"^\+\s*updated_date\s*=", diff_output, re.MULTILINE):
                    # updated_date has been modified in this PR
                    continue

                rule_path = get_path([modified_rule_path])
                metadata = pytoml.loads(rule_path.read_text(encoding="utf-8")).get("metadata") or {}
                if "updated_date" not in metadata:
                    # Explicit updated_date was not found -> do not require a bump
                    continue

                updated_date = metadata["updated_date"]
                if isinstance(updated_date, datetime):
                    if updated_date.tzinfo is None:
                        updated_date = updated_date.replace(tzinfo=UTC)
                    updated_date = updated_date.astimezone(UTC).date()
                elif isinstance(updated_date, date):
                    pass
                elif isinstance(updated_date, str):
                    updated_date = date.fromisoformat(updated_date.replace("/", "-").split("T")[0])
                else:
                    failed_rules.append(f"{modified_rule_path}")
                    continue

                # Same-day follow-up tunings may leave updated_date unchanged.
                # Compare in UTC so evening local edits still match CI runners.
                if updated_date == today_utc:
                    continue

                failed_rules.append(f"{modified_rule_path}")

            if failed_rules:
                fail_msg = (
                    "Modified rules must bump updated_date, already be today's UTC date, "
                    "or omit metadata.updated_date. Failed:\n"
                )
                self.fail(fail_msg + "\n".join(failed_rules))

    @unittest.skipIf(
        PACKAGE_STACK_VERSION < Version.parse("8.3.0"),
        "Test only applicable to 8.3+ stacks regarding related integrations build time field.",
    )
    def test_integration_tag(self):  # noqa: PLR0912, PLR0915
        """Test integration rules defined by metadata tag."""
        failures = []
        non_dataset_packages = [*definitions.NON_DATASET_PACKAGES, "winlog"]

        packages_manifest = load_integrations_manifests()
        valid_integration_folders = [p.name for p in list(Path(INTEGRATION_RULE_DIR).glob("*")) if p.name != "endpoint"]

        for rule in self.all_rules:
            # TODO: temp bypass for esql rules; once parsed, we should be able to look for indexes via `FROM`
            if not rule.contents.data.get("index"):
                continue
            if isinstance(rule.contents.data, QueryRuleData) and rule.contents.data.language != "lucene":
                rule_integrations = rule.contents.metadata.get("integration") or []
                rule_integrations = [rule_integrations] if isinstance(rule_integrations, str) else rule_integrations
                rule_promotion = rule.contents.metadata.get("promotion")
                data = rule.contents.data
                meta = rule.contents.metadata
                package_integrations = TOMLRuleContents.get_packaged_integrations(data, meta, packages_manifest)
                package_integrations_list = {integration["package"] for integration in package_integrations}
                indices = data.get("index") or []
                for rule_integration in rule_integrations:
                    if (
                        "even.dataset" in rule.contents.data.query
                        and not package_integrations
                        and not rule_promotion
                        and rule_integration not in definitions.NON_DATASET_PACKAGES
                    ):
                        err_msg = f"{self.rule_str(rule)} {rule_integration} tag, but integration not \
                                found in manifests/schemas."
                        failures.append(err_msg)

                    # checks if the rule path matches the intended integration
                    # excludes BBR rules
                    if (
                        rule_integration in valid_integration_folders
                        and not hasattr(rule.contents.data, "building_block_type")
                        and rule.path.parent.name not in rule_integrations
                    ):
                        err_msg = f"{self.rule_str(rule)} {rule_integration} tag, path is {rule.path.parent.name}"
                        failures.append(err_msg)

                    # checks if an index pattern exists if the package integration tag exists
                    # and is of pattern logs-{integration}*
                    integration_string = "|".join(indices)
                    if not re.search(f"logs-{rule_integration}*", integration_string):
                        if (
                            (rule_integration == "windows" and re.search("winlog", integration_string))
                            or any(
                                ri in [*map(str.lower, definitions.MACHINE_LEARNING_PACKAGES)]
                                for ri in rule_integrations
                            )
                        ) or (
                            rule_integration == "apm"
                            and re.search("apm-*-transaction*|traces-apm*", integration_string)
                        ):
                            continue
                        if rule.contents.data.type == "threat_match":
                            continue
                        if indices == [".alerts-security.*"]:
                            continue
                        err_msg = f"{self.rule_str(rule)} {rule_integration} tag, index pattern missing or incorrect."
                        failures.append(err_msg)

                # checks if event.dataset exists in query object and a tag exists in metadata
                # checks if metadata tag matches from a list of integrations in EPR
                if package_integrations and sorted(rule_integrations) != sorted(package_integrations_list):
                    err_msg = (
                        f"{self.rule_str(rule)} integration tags: {rule_integrations} != "
                        f"package integrations: {package_integrations_list}"
                    )
                    failures.append(err_msg)
                # checks if rule has index pattern integration and the integration tag exists
                # ignore the External Alerts rule, Threat Indicator Matching Rules, Guided onboarding
                elif any(
                    re.search("|".join(non_dataset_packages), i, re.IGNORECASE)
                    for i in rule.contents.data.get("index") or []
                ):
                    if (
                        not rule.contents.metadata.integration
                        and rule.id not in definitions.IGNORE_IDS
                        and rule.contents.data.type not in definitions.MACHINE_LEARNING
                        and indices != [".alerts-security.*"]
                    ):
                        err_msg = (
                            f"substrings {non_dataset_packages} found in "
                            f"{self.rule_str(rule)} rule index patterns are {rule.contents.data.index},"
                            f"but no integration tag found"
                        )
                        failures.append(err_msg)

                # checks for a defined index pattern, the related integration exists in metadata
                expected_integrations, missing_integrations = set(), set()
                ignore_ml_packages = any(
                    ri in [*map(str.lower, definitions.MACHINE_LEARNING_PACKAGES)] for ri in rule_integrations
                )
                for index in indices:
                    if (
                        index in definitions.IGNORE_INDICES
                        or ignore_ml_packages
                        or rule.id in definitions.IGNORE_IDS
                        or rule.contents.data.type == "threat_match"
                    ):
                        continue
                    # Outlier integration log pattern to identify integration
                    if index == "apm-*-transaction*":
                        index_map = ["apm"]
                    else:
                        # Split by hyphen to get the second part of index
                        index_part1, _, index_part2 = index.partition("-")
                        #  Use regular expression to extract alphanumeric words, which is integration name
                        parsed_integration = re.search(r"\b\w+\b", index_part2 or index_part1)
                        index_map = [parsed_integration.group(0) if parsed_integration else None]
                    if not index_map:
                        self.fail(f"{self.rule_str(rule)} Could not determine the integration from Index {index}")
                    expected_integrations.update(index_map)
                missing_integrations.update(expected_integrations.difference(set(rule_integrations)))
                if missing_integrations:
                    error_msg = f"{self.rule_str(rule)} Missing integration metadata: {', '.join(missing_integrations)}"
                    failures.append(error_msg)

        if failures:
            err_msg = """
                The following rules have missing or invalid integrations tags.
                Try updating the integrations manifest file:
                    - `python -m detection_rules dev integrations build-manifests`\n
                """
            self.fail(err_msg + "\n".join(failures))

    def test_invalid_queries(self):
        invalid_queries_eql = [
            """file where file.fake: (
                "token","assig", "pssc", "keystore", "pub", "pgp.asc", "ps1xml", "pem", "gpg.sig", "der", "key",
                "p7r", "p12", "asc", "jks", "p7b", "signature", "gpg", "pgp.sig", "sst", "pgp", "gpgz", "pfx", "crt",
                "p8", "sig", "pkcs7", "jceks", "pkcs8", "psc1", "p7c", "csr", "cer", "spc", "ps2xml")
            """
        ]
        invalid_integration_queries_eql = [
            """file where event.dataset == "google_workspace.drive" and event.action : ("copy", "view", "download") and
                    google_workspace.drive.fake: "people_with_link" and source.user.email == "" and
                    file.extension: (
                        "token","assig", "pssc", "keystore", "pub", "pgp.asc", "ps1xml", "pem", "gpg.sig", "der", "key",
                        "p7r", "p12", "asc", "jks", "p7b", "signature", "gpg", "pgp.sig", "sst", "pgp", "gpgz", "pfx",
                        "crt", "p8", "sig", "pkcs7", "jceks", "pkcs8", "psc1", "p7c", "csr", "cer", "spc", "ps2xml")
            """,
            """file where event.dataset == "google_workspace.drive" and event.action : ("copy", "view", "download") and
                    google_workspace.drive.visibility: "people_with_link" and source.user.email == "" and
                    file.fake: (
                        "token","assig", "pssc", "keystore", "pub", "pgp.asc", "ps1xml", "pem", "gpg.sig", "der", "key",
                        "p7r", "p12", "asc", "jks", "p7b", "signature", "gpg", "pgp.sig", "sst", "pgp", "gpgz",
                        "pfx", "crt", "p8", "sig", "pkcs7", "jceks", "pkcs8", "psc1", "p7c", "csr", "cer", "spc",
                        "ps2xml")
            """,
        ]

        valid_queries_eql = [
            """file where file.extension: (
                "token","assig", "pssc", "keystore", "pub", "pgp.asc", "ps1xml", "pem",
                "p7r", "p12", "asc", "jks", "p7b", "signature", "gpg", "pgp.sig", "sst",
                "p8", "sig", "pkcs7", "jceks", "pkcs8", "psc1", "p7c", "csr", "cer")
            """,
            """file where event.dataset == "google_workspace.drive" and event.action : ("copy", "view", "download") and
                    google_workspace.drive.visibility: "people_with_link" and source.user.email == "" and
                    file.extension: (
                        "token","assig", "pssc", "keystore", "pub", "pgp.asc", "ps1xml", "pem", "gpg.sig", "der", "key",
                        "p7r", "p12", "asc", "jks", "p7b", "signature", "gpg", "pgp.sig", "sst", "pgp", "gpgz", "pfx",
                        "p8", "sig", "pkcs7", "jceks", "pkcs8", "psc1", "p7c", "csr", "cer", "spc", "ps2xml")
            """,
        ]

        invalid_queries_kql = [
            """
            event.fake:"google_workspace.admin" and event.action:"CREATE_DATA_TRANSFER_REQUEST"
              and event.category:"iam" and google_workspace.admin.application.name:Drive*
            """
        ]
        invalid_integration_queries_kql = [
            """
            event.dataset:"google_workspace.admin" and event.action:"CREATE_DATA_TRANSFER_REQUEST"
              and event.category:"iam" and google_workspace.fake:Drive*
            """
        ]

        valid_queries_kql = [
            """
            event.dataset:"google_workspace.admin" and event.action:"CREATE_DATA_TRANSFER_REQUEST"
              and event.category:"iam" and google_workspace.admin.application.name:Drive*
            """,
            """
            event.dataset:"google_workspace.admin" and event.action:"CREATE_DATA_TRANSFER_REQUEST"
            """,
        ]

        # integration validation accepts only fields the package declares plus non-ecs-schema.json entries for the
        # rule's index patterns, so the synthetic rules read the same google_workspace patterns real rules use
        base_fields_eql = {
            "author": ["Elastic"],
            "description": "test description",
            "index": ["filebeat-*", "logs-google_workspace.drive-*"],
            "language": "eql",
            "license": "Elastic License v2",
            "name": "test rule",
            "risk_score": 21,
            "rule_id": str(uuid.uuid4()),
            "severity": "low",
            "type": "eql",
        }

        base_fields_kql = {
            "author": ["Elastic"],
            "description": "test description",
            "index": ["filebeat-*", "logs-google_workspace*"],
            "language": "kuery",
            "license": "Elastic License v2",
            "name": "test rule",
            "risk_score": 21,
            "rule_id": str(uuid.uuid4()),
            "severity": "low",
            "type": "query",
        }

        def build_rule(query: str, query_language: str):
            metadata = {
                "creation_date": "1970/01/01",
                "integration": ["google_workspace"],
                "updated_date": "1970/01/01",
                "query_schema_validation": True,
                "maturity": "production",
                "min_stack_version": load_current_package_version(),
            }
            if query_language == "eql":
                data = base_fields_eql.copy()
            elif query_language == "kuery":
                data = base_fields_kql.copy()
            data["query"] = query
            obj = {"metadata": metadata, "rule": data}
            return TOMLRuleContents.from_dict(obj)

        # eql
        for query in valid_queries_eql:
            build_rule(query, "eql")

        for query in invalid_queries_eql:
            with self.assertRaises(eql.EqlSchemaError):
                build_rule(query, "eql")

        for query in invalid_integration_queries_eql:
            with self.assertRaises(eql.EqlSchemaError):
                build_rule(query, "eql")
        # kql
        for query in valid_queries_kql:
            build_rule(query, "kuery")

        for query in invalid_queries_kql:
            with self.assertRaises(kql.KqlParseError):
                build_rule(query, "kuery")

        for query in invalid_integration_queries_kql:
            with self.assertRaises(kql.KqlParseError):
                build_rule(query, "kuery")

    def test_min_stack_version_supported(self):
        """Test that rules have a min_stack_version that is supported in stack-schema-map.yaml."""
        failures = []
        # Load supported stack versions from stack-schema-map.yaml
        stack_map = load_etc_dump(["stack-schema-map.yaml"])

        # Get the minimum supported stack version as version object
        min_supported = min(stack_map.keys(), key=Version.parse)
        # Load all production rules
        for rule in self.all_rules:
            min_stack_version = rule.contents.metadata.get("min_stack_version")
            if not min_stack_version:
                continue  # skip rules without min_stack_version
            # Compare versions using semantic versioning
            if Version.parse(min_stack_version) < min_supported:
                failures.append(
                    f"{self.rule_str(rule)} min_stack_version={min_stack_version} < supported={min_supported}"
                )

        if failures:
            fail_msg = "The following rules have min_stack_version lower than the minimum supported in stack-schema-map.yaml:\n"
            self.fail(fail_msg + "\n".join(failures))


class TestIntegrationRules(BaseRuleTest):
    """Test integration rules."""

    def test_rule_demotions(self):
        """Test to ensure a locked rule is not dropped to development, only deprecated"""
        versions = loaded_version_lock.version_lock
        failures = []

        for rule in self.all_rules:
            if rule.id in versions and rule.contents.metadata.maturity not in ("production", "deprecated"):
                err_msg = f"{self.rule_str(rule)} a version locked rule can only go from production to deprecated\n"
                err_msg += f"Actual: {rule.contents.metadata.maturity}"
                failures.append(err_msg)

        if failures:
            err_msg = "\n".join(failures)
            self.fail(f"The following rules have been improperly demoted:\n{err_msg}")

    def test_all_min_stack_rules_have_comment(self):
        failures = [
            (
                f"{self.rule_str(rule)} missing `metadata.min_stack_comments`. min_stack_version: "
                f"{rule.contents.metadata.min_stack_version}"
            )
            for rule in self.all_rules
            if rule.contents.metadata.min_stack_version and not rule.contents.metadata.min_stack_comments
        ]

        if failures:
            err_msg = "\n".join(failures)
            self.fail(
                f"The following ({len(failures)}) rules have a `min_stack_version` defined but missing comments:"
                f"\n{err_msg}"
            )

    def test_ml_integration_jobs_exist(self):
        """Test that machine learning jobs exist in the integration."""
        failures = []

        ml_integration_names = list(map(str.lower, definitions.MACHINE_LEARNING_PACKAGES))
        integration_schemas = load_integrations_schemas()
        integration_manifests = load_integrations_manifests()

        for rule in self.all_rules:
            if rule.contents.data.type == "machine_learning":
                ml_integration_name = next(
                    (i for i in rule.contents.metadata.integration if i in ml_integration_names), None
                )
                if ml_integration_name:
                    if "machine_learning_job_id" not in dir(rule.contents.data):
                        failures.append(f"{self.rule_str(rule)} missing `machine_learning_job_id`")
                    else:
                        rule_job_id = rule.contents.data.machine_learning_job_id
                        ml_schema = integration_schemas.get(ml_integration_name)
                        min_version = Version.parse(
                            rule.contents.metadata.min_stack_version or load_current_package_version(),
                            optional_minor_and_patch=True,
                        )
                        latest_compat_ver = find_latest_compatible_version(
                            package=ml_integration_name,
                            integration="",
                            rule_stack_version=min_version,
                            packages_manifest=integration_manifests,
                        )
                        compat_integration_schema = ml_schema[latest_compat_ver[0]]
                        if rule_job_id not in compat_integration_schema["jobs"]:
                            failures.append(
                                f"{self.rule_str(rule)} machine_learning_job_id `{rule_job_id}` not found "
                                f"in version `{latest_compat_ver[0]}` of `{ml_integration_name}` integration. "
                                f"existing jobs: {compat_integration_schema['jobs']}"
                            )

        if failures:
            err_msg = "\n".join(failures)
            self.fail(
                f"The following ({len(failures)}) rules are missing a valid `machine_learning_job_id`:\n{err_msg}"
            )

    @unittest.skipIf(os.environ.get("CUSTOM_RULES_DIR"), "Skipping test for custom rules.")
    def test_preserve_upstream_protected_rule_id_name(self):
        """
        Ensure upstream referenced rule IDs and rule names remain unchanged
        """
        protected_rules = {"9a1a2dae-0b5f-4c3d-8305-a268d404c306": "Endpoint Security (Elastic Defend)"}

        failures: list[str] = []
        for rule_id, rule_name in protected_rules.items():
            try:
                if rule_name != self.rc.id_map[rule_id].name:
                    failures.append(
                        f"Protected rule_id {rule_id} name modified from '{rule_name}' to '{self.rc.id_map[rule_id].name}' - review upstream impact"
                    )
            except KeyError:
                failures.append(
                    f"Protected rule: {rule_name} rule_id: {rule_id} missing/modified - review upstream impact"
                )

        if failures:
            fail_msg = """
            The following protected prebuilt rules have missing/modified rule IDs or names \n
            """
            self.fail(fail_msg + "\n".join(failures))


class TestRuleTiming(BaseRuleTest):
    """Test rule timing and timestamps."""

    def test_event_override(self):
        """Test that timestamp_override is properly applied to rules."""
        # when kql: always require (fallback to @timestamp enabled)
        # when eql:
        # - sequences: never
        # - min_stack_version >= 8.2: any - fallback to @timestamp enabled https://github.com/elastic/kibana/pull/127989
        # - if 'event.ingested' is missing, '@timestamp' will be default
        errors = []

        for rule in self.all_rules:
            # skip rules that do not leverage queries (i.e. machine learning)
            # filters to acceptable query languages in definitions.FilterLanguages
            # QueryRuleData should inherently ignore machine learning rules
            if isinstance(rule.contents.data, QueryRuleData):
                rule_language = rule.contents.data.language
                has_event_ingested = rule.contents.data.get("timestamp_override") == "event.ingested"
                rule_str = self.rule_str(rule, trailer=None)

                if not has_event_ingested:
                    # TODO: determine if we expand this to ES|QL
                    # ignores any rule that does not use EQL or KQL queries specifically
                    # this does not avoid rule types where variants of KQL are used (e.g. new terms)
                    if rule_language not in ("eql", "kuery") or getattr(rule.contents.data, "is_sequence", False):
                        continue
                    errors.append(f"{rule_str} - rule must have `timestamp_override: event.ingested`")

        if errors:
            self.fail("The following rules are invalid:\n" + "\n".join(errors))

    def test_required_lookback(self):
        """Ensure endpoint rules have the proper lookback time."""
        long_indexes = {"logs-endpoint.events.*"}
        missing = []

        for rule in self.all_rules:
            contents = rule.contents

            if (
                isinstance(contents.data, QueryRuleData)
                and (set(getattr(contents.data, "index", None) or []) & long_indexes)
                and not contents.data.from_
            ):
                missing.append(rule)

        if missing:
            rules_str = "\n ".join(self.rule_str(r, trailer=None) for r in missing)
            err_msg = f"The following rules should have a longer `from` defined, due to indexes used\n {rules_str}"
            self.fail(err_msg)

    def test_eql_lookback(self):
        """Ensure EQL rules lookback => max_span, when defined."""
        unknowns = []
        invalids = []
        ten_minutes = 10 * 60 * 1000

        for rule in self.all_rules:
            if rule.contents.data.type == "eql" and rule.contents.data.max_span:
                if rule.contents.data.look_back == "unknown":
                    unknowns.append(self.rule_str(rule, trailer=None))
                else:
                    look_back = rule.contents.data.look_back
                    max_span = rule.contents.data.max_span
                    expected = look_back + ten_minutes

                    if expected < max_span:
                        invalids.append(
                            f"{self.rule_str(rule)} lookback: {look_back}, maxspan: {max_span}, expected: >={expected}"
                        )

        if unknowns:
            warn_str = "\n".join(unknowns)
            print(f"WARNING: Unable to determine lookbacks for the following rules:\n{warn_str}")

        if invalids:
            invalids_str = "\n".join(invalids)
            self.fail(f"The following rules have longer max_spans than lookbacks:\n{invalids_str}")

    def test_eql_interval_to_maxspan(self):
        """Check the ratio of interval to maxspan for eql rules."""
        invalids = []
        five_minutes = 5 * 60 * 1000

        for rule in self.all_rules:
            if rule.contents.data.type == "eql":
                interval = rule.contents.data.interval or five_minutes
                maxspan = rule.contents.data.max_span
                ratio = rule.contents.data.interval_ratio

                # we want to test for at least a ratio of: interval >= 1/2 maxspan
                # but we only want to make an exception and cap the ratio at 5m interval (2.5m maxspan)
                if maxspan and maxspan > (five_minutes / 2) and ratio and ratio < 0.5:
                    expected = maxspan // 2
                    err_msg = f"{self.rule_str(rule)} interval: {interval}, maxspan: {maxspan}, expected: >={expected}"
                    invalids.append(err_msg)

        if invalids:
            invalids_str = "\n".join(invalids)
            self.fail(f"The following rules have intervals too short for their given max_spans (ms):\n{invalids_str}")


class TestLicense(BaseRuleTest):
    """Test rule license."""

    @unittest.skipIf(os.environ.get("CUSTOM_RULES_DIR"), "Skipping test for custom rules.")
    def test_elastic_license_only_v2(self):
        """Test to ensure that production rules with the elastic license are only v2."""
        for rule in self.all_rules:
            rule_license = rule.contents.data.license
            if "elastic license" in rule_license.lower():
                err_msg = f"{self.rule_str(rule)} If Elastic License is used, only v2 should be used"
                self.assertEqual(rule_license, "Elastic License v2", err_msg)


class TestIncompatibleFields(BaseRuleTest):
    """Test stack restricted fields do not backport beyond allowable limits."""

    def test_rule_backports_for_restricted_fields(self):
        """Test that stack restricted fields will not backport to older rule versions."""
        invalid_rules = []

        for rule in self.all_rules:
            invalid = rule.contents.check_restricted_fields_compatibility()
            if invalid:
                invalid_rules.append(f"{self.rule_str(rule)} {invalid}")

        if invalid_rules:
            invalid_str = "\n".join(invalid_rules)
            err_msg = "The following rules have min_stack_versions lower than allowed for restricted fields:\n"
            err_msg += invalid_str
            self.fail(err_msg)


class TestBuildTimeFields(BaseRuleTest):
    """Test validity of build-time fields."""

    def test_build_fields_min_stack(self):
        """Test that newly introduced build-time fields for a min_stack for applicable rules."""
        current_stack_ver = PACKAGE_STACK_VERSION
        min_supported_stack_version = get_min_supported_stack_version()
        invalids = []

        for rule in self.all_rules:
            min_stack = rule.contents.metadata.min_stack_version
            build_fields = rule.contents.data.get_build_fields()

            errors = []
            for build_field, field_versions in build_fields.items():
                start_ver, _ = field_versions
                # when a _new_ build time field is introduced, _all_ rules _must_ have a min_stack_version for the stack
                # version in which the field was introduced. This is because the initial change will result in a hash
                # change which is different because of the build time fields.
                # This also ensures that the introduced version is greater than the min supported, in order to age off
                # old and unneeded checks. (i.e. 8.3.0 < 8.9.0 min supported, so it is irrelevant now)
                if (
                    start_ver
                    and current_stack_ver >= start_ver >= min_supported_stack_version
                    and (min_stack is None or not Version.parse(min_stack) >= start_ver)
                ):
                    errors.append(f"{build_field} >= {start_ver}")

            if errors:
                err_str = ", ".join(errors)
                invalids.append(
                    f"{self.rule_str(rule)} uses a rule type with build fields requiring min_stack_versions"
                    f" to be set: {err_str}"
                )

            if invalids:
                self.fail(invalids)


class TestRiskScoreMismatch(BaseRuleTest):
    """Test that severity and risk_score fields contain corresponding values"""

    def test_rule_risk_score_severity_mismatch(self):
        invalid_list = []
        risk_severity = {
            "critical": (74, 100),  # updated range for critical
            "high": (48, 73),  # updated range for high
            "medium": (22, 47),  # updated range for medium
            "low": (0, 21),  # updated range for low
        }
        for rule in self.all_rules:
            severity = rule.contents.data.severity
            risk_score = rule.contents.data.risk_score

            # Check if the risk_score falls within the range for the severity level
            min_score, max_score = risk_severity[severity]
            if not min_score <= risk_score <= max_score:
                invalid_list.append(f"{self.rule_str(rule)} Severity: {severity}, Risk Score: {risk_score}")

        if invalid_list:
            invalid_str = "\n".join(invalid_list)
            err_msg = "The following rules have mismatches between Severity and Risk Score field values:\n"
            err_msg += invalid_str
            self.fail(err_msg)


class TestInvestigationGuide(BaseRuleTest):
    """Test investigation guide content."""

    def test_note_contains_triage_and_analysis(self):
        """Ensure the note field contains Triage and analysis content for Elastic rules."""
        failures = []

        for rule in self.all_rules:
            if (
                not rule.contents.data.is_elastic_rule
                or rule.contents.data.building_block_type
                or rule.contents.data.severity in ("medium", "low")
            ):
                # dont enforce
                continue

            note_field = rule.contents.data.get("note")

            # Check if note field contains ## Triage and analysis
            if not note_field or "## triage and analysis" not in note_field.casefold():
                failures.append(f"{self.rule_str(rule)}: note field is missing ## Triage and analysis content.")

        if failures:
            fail_msg = "The following rules failed the note validation (missing investigation guide content):\n"
            self.fail(fail_msg + "\n".join(failures))

    def test_investigation_guide_uses_rule_name(self):
        """Check if investigation guide uses rule name in the title."""
        errors = []
        for rule in self.all_rules.rules:
            note = rule.contents.data.get("note")
            # Check if `### Investigating` is present and if so, check if it is followed by the rule name.
            if note and "### Investigating" in note:
                results = re.search(rf"### Investigating\s+{re.escape(rule.name)}", note, re.I | re.M)
                if results is None:
                    errors.append(f"{self.rule_str(rule)} investigation guide does not use rule name in the title")
        if errors:
            self.fail("\n".join(errors))


class TestNoteMarkdownPlugins(BaseRuleTest):
    """Test investigation guide markdown plugin syntax and placeholders."""

    def test_plugin_placeholders_match_entries(self):
        """Test that the number of plugin entries match their respective placeholders in note."""
        for rule in self.all_rules:
            has_transform = rule.contents.get("transform") is not None
            has_note = rule.contents.data.get("note") is not None
            note = rule.contents.data.note

            if has_transform:
                if not has_note:
                    self.fail(f"{self.rule_str(rule)} transformed defined with no note")
            elif not has_note:
                continue

            note_template = PatchedTemplate(note)
            identifiers = [i for i in note_template.get_identifiers() if "_" in i]

            if not has_transform:
                if identifiers:
                    self.fail(f"{self.rule_str(rule)} note contains plugin placeholders with no transform entries")
                else:
                    continue

            transform = rule.contents.transform
            transform_counts = {plugin: len(entries) for plugin, entries in transform.to_dict().items()}

            note_counts = defaultdict(int)
            for identifier in identifiers:
                # "$" is used for other things, so this verifies the pattern of a trailing "_" followed by ints
                if "_" not in identifier:
                    continue
                dash_index = identifier.rindex("_")
                if dash_index == len(identifier) or not identifier[dash_index + 1 :].isdigit():
                    continue

                plugin, _ = identifier.split("_")
                if plugin in transform_counts:
                    note_counts[plugin] += 1

            err_msg = f"{self.rule_str(rule)} plugin entry count mismatch between transform and note"
            self.assertDictEqual(transform_counts, note_counts, err_msg)

    def test_if_plugins_explicitly_defined(self):
        """Check if plugins are explicitly defined with the pattern in note vs using transform."""
        for rule in self.all_rules:
            note = rule.contents.data.get("note")
            if note is not None:
                results = re.search(r"(!{osquery|!{investigate)", note, re.I | re.M)
                err_msg = f"{self.rule_str(rule)} investigation guide plugin pattern detected! Use Transform"
                self.assertIsNone(results, err_msg)


class TestAlertSuppression(BaseRuleTest):
    """Test rule alert suppression."""

    @unittest.skipIf(
        PACKAGE_STACK_VERSION < Version.parse("8.8.0"),
        "Test only applicable to 8.8+ stacks for rule alert suppression feature.",
    )
    def test_group_field_in_schemas(self):
        """Test to ensure the fields are defined is in ECS/Beats/Integrations schema."""
        for rule in self.all_rules:
            if rule.contents.data.get("alert_suppression"):
                if isinstance(rule.contents.data.alert_suppression, AlertSuppressionMapping):
                    group_by_fields = rule.contents.data.alert_suppression.group_by
                elif isinstance(rule.contents.data.alert_suppression, ThresholdAlertSuppression):
                    group_by_fields = rule.contents.data.threshold.field
                min_stack_version = rule.contents.metadata.get("min_stack_version")
                if min_stack_version is None:
                    min_stack_version = Version.parse(load_current_package_version(), optional_minor_and_patch=True)
                else:
                    min_stack_version = Version.parse(min_stack_version)
                integration_tag = rule.contents.metadata.get("integration")
                ecs_version = get_stack_schemas()[str(min_stack_version)]["ecs"]
                beats_version = get_stack_schemas()[str(min_stack_version)]["beats"]
                queryvalidator = QueryValidator(rule.contents.data.query)
                _, _, schema = queryvalidator.get_beats_schema([], beats_version, ecs_version)
                # copy: the returned schema is a memoized object shared by every caller, so updating it in place
                # would leak this rule's integration fields into every later schema lookup in the test run
                schema = dict(schema)
                if integration_tag:
                    # if integration tag exists in rule, append integration schema to existing schema
                    # grabs the latest
                    integration_schemas = load_integrations_schemas()
                    for ints in integration_tag:
                        integration_schema = integration_schemas[ints]
                        int_schema = integration_schema[list(integration_schema.keys())[-1]]
                        for data_source in int_schema:
                            schema.update(**int_schema[data_source])
                for fld in group_by_fields:
                    # ES|QL rules may suppress on dynamic fields computed by the query (e.g. EVAL/GROK
                    # columns using the `Esql.` prefix convention), which are not in any schema. The field
                    # must still be produced by the query: an assignment (EVAL/STATS/ENRICH ... WITH),
                    # a RENAME ... AS target, or a GROK/DISSECT capture.
                    if rule.contents.data.type == "esql" and fld.startswith(definitions.ESQL_DYNAMIC_FIELD_PREFIXES):
                        field = re.escape(fld)
                        self.assertRegex(
                            rule.contents.data.query,
                            rf"\b{field}\s*=(?!=)|\bAS\s+{field}\b|[:{{]{field}}}",
                            f"{self.rule_str(rule)} alert suppression field {fld} is a dynamic "
                            "ES|QL field but is not computed anywhere in the query",
                        )
                        continue
                    if fld not in schema:
                        self.fail(
                            f"{self.rule_str(rule)} alert suppression field {fld} not \
                            found in ECS, Beats, or non-ecs schemas"
                        )

    @unittest.skipIf(
        PACKAGE_STACK_VERSION < Version.parse("8.14.0") or PACKAGE_STACK_VERSION >= Version.parse("8.18.0"),
        "Test is applicable to 8.14 --> 8.17 stacks for eql non-sequence rule alert suppression feature.",
    )
    def test_eql_non_sequence_support_only(self):
        for rule in self.all_rules:
            if (
                isinstance(rule.contents.data, EQLRuleData)
                and rule.contents.data.get("alert_suppression")
                and rule.contents.data.is_sequence
            ):
                # is_sequence method not yet available during schema validation
                # so we have to check in a unit test
                self.fail(f"{self.rule_str(rule)} Sequence rules cannot have alert suppression")


class TestEQLEventFieldUsage(BaseRuleTest):
    """Test that EQL rules reference fields mapped in the endpoint integration schema."""

    SAFE_EVENT_TYPES: ClassVar[set[str]] = {"process", "any"}
    ALERT_INDEX_HINTS: ClassVar[tuple[str, ...]] = (
        ".alerts-security.",
        "logs-endpoint.alerts",
        "-alerts-",
    )
    EVENT_TYPE_TO_DATASET: ClassVar[dict[str, str]] = {
        "file": "file",
        "network": "network",
        "registry": "registry",
        "library": "library",
        "dns": "network",
    }

    @classmethod
    def _bad_fields_for_event_query(
        cls,
        event_query: eql.ast.EventQuery,
        schema_by_dataset: dict[str, dict[str, str]],
    ) -> tuple[str, list[str]] | None:
        if event_query.event_type in cls.SAFE_EVENT_TYPES:
            return None
        dataset = cls.EVENT_TYPE_TO_DATASET.get(event_query.event_type)
        if not dataset or dataset not in schema_by_dataset:
            return None
        schema_fields = schema_by_dataset[dataset]
        bad_fields = sorted(
            {
                str(node)
                for node in event_query
                if isinstance(node, eql.ast.Field)
                and str(node).startswith("process.")
                and str(node) not in schema_fields
            }
        )
        return (dataset, bad_fields) if bad_fields else None

    def test_process_fields_present_in_endpoint_schema(self):
        """Ensure process.* fields used in non-process EQL clauses exist in the endpoint integration schema."""
        schemas = load_integrations_schemas()
        endpoint_versions = schemas.get("endpoint", {})
        if not endpoint_versions:
            self.skipTest("endpoint integration schema not available")
        latest = sorted(endpoint_versions, key=Version.parse)[-1]
        schema_by_dataset = endpoint_versions[latest]

        offenders: list[str] = []
        for rule in self.all_rules:
            data = rule.contents.data
            if not isinstance(data, EQLRuleData):
                continue

            indices = data.get("index") or []
            if not any("logs-endpoint.events." in idx for idx in indices):
                continue
            if any(any(hint in idx for hint in self.ALERT_INDEX_HINTS) for idx in indices):
                continue

            try:
                rule_ast = data.ast
            except Exception:  # noqa: BLE001, S112
                continue
            if rule_ast is None:
                continue

            first = rule_ast.first
            event_queries = (
                [sq.query for sq in first.queries] if isinstance(first, (eql.ast.Sequence, eql.ast.Join)) else [first]
            )

            for event_query in event_queries:
                if not isinstance(event_query, eql.ast.EventQuery):
                    continue
                result = self._bad_fields_for_event_query(event_query, schema_by_dataset)
                if result is None:
                    continue
                dataset, bad_fields = result
                offenders.append(
                    f"{self.rule_str(rule, trailer=None)} references {bad_fields} "
                    f"inside `{event_query.event_type} where` but the endpoint integration "
                    f"schema (dataset `{dataset}`) does not include these fields"
                )
                break

        if offenders:
            self.fail(
                "process.* fields below are not in the endpoint integration schema for the "
                "targeted dataset, so the predicates referencing them never match. Move the "
                "check into a `process where` clause (e.g. via an EQL sequence) or use a field "
                "that the dataset actually populates.\nOffenders:\n  - " + "\n  - ".join(offenders)
            )
