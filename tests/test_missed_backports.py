# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
# or more contributor license agreements. Licensed under the Elastic License
# 2.0; you may not use this file except in compliance with the Elastic License
# 2.0.

"""Test the missed-backport check helpers."""

import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from semver import Version

from detection_rules.devtools import (
    MergedPullRequest,
    MissedBackport,
    ReleaseBranchHistory,
    find_missed_backports,
    is_backported,
    load_backport_allowlist,
    render_missed_backports_report,
    rule_requires_newer_stack,
)

MERGE_SHA = "a" * 40
MERGED_AT = datetime(2026, 9, 18, 12, tzinfo=UTC)
CUTOFF = MERGED_AT + timedelta(days=1)
DOCSET = "docs/docset.yml"


def make_pr(labels: tuple[str, ...] = ("backport: auto",), merged_at: datetime = MERGED_AT) -> MergedPullRequest:
    """Build a merged PR for the tests."""
    return MergedPullRequest(
        number=6840,
        title="Suppress docs-builder autolink hint",
        url="https://github.com/elastic/detection-rules/pull/6840",
        merged_at=merged_at,
        merge_sha=MERGE_SHA,
        labels=frozenset(labels),
    )


def make_history(trailers: tuple[str, ...] = (), subject_prs: tuple[str, ...] = ()) -> ReleaseBranchHistory:
    """Build the history of the 8.19 release branch for the tests."""
    return ReleaseBranchHistory(
        branch="8.19",
        ref="origin/8.19",
        stack_version=Version.parse("8.19", optional_minor_and_patch=True),
        trailers=frozenset(trailers),
        subject_prs=frozenset(subject_prs),
    )


class FakeGit:
    """Answer the git commands the missed-backport check runs, from canned blob ids."""

    def __init__(self, blobs: dict[str, str], ancestor: bool = False) -> None:
        self.blobs = blobs
        self.ancestor = ancestor

    def __call__(self, *args: str) -> str:
        """Return the output of a git command, or raise like a failed git command."""
        command = args[0]
        if command == "merge-base" and self.ancestor:
            return ""
        if command == "cat-file":
            return ""
        if command == "diff":
            return f"M\t{DOCSET}"
        if command == "rev-parse" and args[-1] in self.blobs:
            return self.blobs[args[-1]]
        raise subprocess.CalledProcessError(1, ["git", *args])


class TestBackportAllowlist(unittest.TestCase):
    """Test loading intended backport gaps."""

    def test_load_allowlist(self):
        """Test that comments and blank lines are ignored and the branch defaults to every branch."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allowlist.txt"
            _ = path.write_text("# header\n\n6840 *    # docs only\n7279 9.6\n1234   # no branch given\n")
            self.assertEqual(load_backport_allowlist(path), {(6840, "*"), (7279, "9.6"), (1234, "*")})

    def test_missing_allowlist(self):
        """Test that a missing allowlist allows nothing."""
        self.assertEqual(load_backport_allowlist(Path("does-not-exist.txt")), set())


class TestBackportDetection(unittest.TestCase):
    """Test deciding whether a merged PR reached a release branch."""

    def test_wants_backport(self):
        """Test that only PRs labeled for auto-backport, and not skipped, are checked."""
        self.assertTrue(make_pr().wants_backport)
        self.assertFalse(make_pr(labels=("backport: auto", "backport: skip")).wants_backport)
        self.assertFalse(make_pr(labels=()).wants_backport)

    def test_rule_requires_newer_stack(self):
        """Test comparing a rule's min_stack_version with the target stack version."""
        rule = '[metadata]\nmin_stack_version = "9.1.0"\n\n[rule]\nname = "test"\n'
        self.assertTrue(rule_requires_newer_stack(rule, Version.parse("8.19.0")))
        self.assertFalse(rule_requires_newer_stack(rule, Version.parse("9.4.0")))
        self.assertFalse(rule_requires_newer_stack('[metadata]\n\n[rule]\nname = "test"\n', Version.parse("8.19.0")))

    def test_is_backported(self):
        """Test the ancestry, cherry-pick trailer and subject PR number markers."""
        pr = make_pr()
        self.assertTrue(is_backported(FakeGit({}, ancestor=True), pr, make_history()))
        self.assertTrue(is_backported(FakeGit({}), pr, make_history(trailers=(MERGE_SHA,))))
        self.assertTrue(is_backported(FakeGit({}), pr, make_history(subject_prs=("6840",))))
        self.assertFalse(is_backported(FakeGit({}), pr, make_history(subject_prs=("6841",))))

    def test_find_missed_backports(self):
        """Test that a file missing from the branch is reported unless the gap is allowed."""
        git = FakeGit({f"{MERGE_SHA}:{DOCSET}": "new", f"origin/8.19:{DOCSET}": "old"})
        pr = make_pr()
        history = make_history()

        checked, missed = find_missed_backports(git, [pr], [history], CUTOFF, set())
        self.assertEqual(checked, 1)
        self.assertEqual(missed, [MissedBackport(pr, "8.19", (DOCSET,))])

        checked, missed = find_missed_backports(git, [pr], [history], CUTOFF, {(6840, "*")})
        self.assertEqual((checked, missed), (1, []))

    def test_content_already_on_branch(self):
        """Test that a PR whose content reached the branch some other way is not reported."""
        git = FakeGit({f"{MERGE_SHA}:{DOCSET}": "new", f"origin/8.19:{DOCSET}": "new"})
        self.assertEqual(find_missed_backports(git, [make_pr()], [make_history()], CUTOFF, set()), (1, []))

    def test_skipped_prs(self):
        """Test that unlabeled PRs and PRs inside the grace period are not checked."""
        git = FakeGit({})
        prs = [make_pr(labels=()), make_pr(merged_at=CUTOFF + timedelta(hours=1))]
        self.assertEqual(find_missed_backports(git, prs, [make_history()], CUTOFF, set()), (0, []))


class TestMissedBackportsReport(unittest.TestCase):
    """Test rendering the missed-backports report."""

    def test_empty_report(self):
        """Test the report when nothing is missing."""
        report = render_missed_backports_report([], 0, ["8.19"], MERGED_AT, CUTOFF)
        self.assertIn("No missed backports found.", report)
        self.assertIn("PRs checked: 0", report)

    def test_report_truncates_files(self):
        """Test that each row lists the first few missing files and counts the rest."""
        files = tuple(f"rules/rule_{i}.toml" for i in range(5))
        report = render_missed_backports_report(
            [MissedBackport(make_pr(), "8.19", files)], 1, ["8.19"], MERGED_AT, CUTOFF
        )
        self.assertIn("[#6840](https://github.com/elastic/detection-rules/pull/6840)", report)
        self.assertIn("`rules/rule_2.toml` (+2 more)", report)
        self.assertNotIn("rules/rule_3.toml", report)
        self.assertIn(f"`{MERGE_SHA[:9]}`", report)
