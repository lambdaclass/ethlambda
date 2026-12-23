#!/usr/bin/env python3
"""Tests of `check_ethlib_diff.py`: what it refuses, on scratch git
repositories and synthetic Lean text. Needs git and nothing else.

Usage: test_check_ethlib_diff.py
"""

import contextlib
import importlib.util
import io
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

# Importing the script would otherwise leave a `__pycache__` in the tree,
# which `verify.sh --full` counts as a change.
sys.dont_write_bytecode = True

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_ethlib_diff", HERE / "check_ethlib_diff.py")
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

# The scratch repositories' own git commands run with the checker's own
# environment (the caller's repository and configuration overrides removed),
# then with no global or system configuration, so no signing, hook or identity
# of the machine's gets in.
SCRATCH_GIT = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "scratch",
    "GIT_AUTHOR_EMAIL": "scratch@example.com",
    "GIT_COMMITTER_NAME": "scratch",
    "GIT_COMMITTER_EMAIL": "scratch@example.com",
}

LEAN = "module\n@[expose] public section\ndef f := 1\nend\n"


class ScratchRepo:
    def __init__(self, test: unittest.TestCase):
        directory = tempfile.TemporaryDirectory()
        test.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        # No template, so no hook of the machine's, and SHA-1 whatever the
        # default object format is: a pin is 40 hex digits.
        self.git("init", "--quiet", "--template=", "--object-format=sha1")
        # Nothing is written before git is known to resolve this directory as
        # its own repository, not one an inherited variable points at.
        toplevel = pathlib.Path(self.git("rev-parse", "--show-toplevel").strip())
        if toplevel.resolve() != self.root.resolve():
            raise AssertionError(f"git resolves {self.root} to {toplevel}")

    def git(self, *args: str) -> str:
        environment = {**checker.git_environment(), **SCRATCH_GIT}
        done = subprocess.run(
            ["git", "-C", str(self.root), *args], env=environment, capture_output=True, text=True, check=True
        )
        return done.stdout

    def write(self, path: str, text: str):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def commit(self, message: str) -> str:
        self.git("add", "--all")
        self.git("commit", "--quiet", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD").strip()


class CheckoutBinding(unittest.TestCase):
    """Every file the checker reads is its blob at the pinned commit, byte for
    byte; `--allow-commit-mismatch` relaxes nothing but `HEAD` being that
    commit."""

    def setUp(self):
        self.repo = ScratchRepo(self)
        self.repo.write("EthLib/A.lean", LEAN)
        self.repo.write("cases/one/meta.yaml", "result: [1]\n")
        self.pinned = self.repo.commit("pin")

    def open(self, allow_commit_mismatch: bool):
        return checker.open_checkout(self.repo.root, self.pinned, allow_commit_mismatch)

    def test_a_clean_checkout_at_the_pin_reads_its_blobs(self):
        checkout, problems, warning = self.open(False)
        self.assertEqual((problems, warning), ([], None))
        self.assertEqual(checkout.read("EthLib/A.lean"), LEAN)
        self.assertEqual(checkout.names("cases"), ["one"])

    def test_a_working_tree_edit_fails_even_when_index_flags_hide_it(self):
        self.repo.write("EthLib/A.lean", LEAN.replace(":= 1", ":= 2"))
        for hide, show in (("--assume-unchanged", "--no-assume-unchanged"), ("--skip-worktree", "--no-skip-worktree")):
            self.repo.git("update-index", hide, "EthLib/A.lean")
            self.assertEqual(self.repo.git("status", "--porcelain", "--untracked-files=all"), "", hide)
            for allow in (False, True):
                checkout, problems, _ = self.open(allow)
                self.assertEqual(problems, [])
                with self.assertRaisesRegex(checker.CheckoutError, "the working tree changed it"):
                    checkout.read("EthLib/A.lean")
            self.repo.git("update-index", show, "EthLib/A.lean")

    def test_an_untracked_file_fails_where_one_is_read(self):
        self.repo.write("EthLib/New.lean", LEAN)
        self.repo.write("cases/two/meta.yaml", "result: [2]\n")
        for allow in (False, True):
            checkout, problems, _ = self.open(allow)
            self.assertEqual(problems, [])
            with self.assertRaisesRegex(checker.CheckoutError, "holds 0 entries at this path"):
                checkout.read("EthLib/New.lean")
            with self.assertRaisesRegex(checker.CheckoutError, r"holds \['two'\] beyond its tree"):
                checkout.names("cases")

    def test_a_commit_mismatch_is_all_the_flag_lets_pass(self):
        self.repo.write("README.md", "unrelated\n")
        later = self.repo.commit("later")
        checkout, problems, warning = self.open(False)
        self.assertEqual(len(problems), 1)
        self.assertIn(f"is at {later}, and the manifest pins {self.pinned}", problems[0])
        self.assertIsNone(warning)
        checkout, problems, warning = self.open(True)
        self.assertEqual(problems, [])
        self.assertIn(later, warning)
        self.assertEqual(checkout.read("EthLib/A.lean"), LEAN)
        # A file the other commit changed is not the pinned commit's.
        self.repo.write("EthLib/A.lean", LEAN.replace(":= 1", ":= 2"))
        self.repo.commit("edit")
        with self.assertRaisesRegex(checker.CheckoutError, "the working tree changed it"):
            self.open(True)[0].read("EthLib/A.lean")

    def test_a_replaced_commit_is_read_as_itself(self):
        """`git replace` swaps an object for another wherever git reads it, so
        the pinned commit could stand for one holding other files."""
        self.repo.write("EthLib/A.lean", LEAN.replace(":= 1", ":= 2"))
        other = self.repo.commit("other")
        self.repo.git("replace", self.pinned, other)
        self.repo.git("reset", "--hard", "--quiet", self.pinned)
        self.assertEqual(self.repo.git("rev-parse", "HEAD").strip(), self.pinned)
        self.assertEqual((self.repo.root / "EthLib/A.lean").read_text(), LEAN.replace(":= 1", ":= 2"))
        for allow in (False, True):
            checkout, problems, _ = self.open(allow)
            self.assertEqual(problems, [])
            with self.assertRaisesRegex(checker.CheckoutError, "the working tree changed it"):
                checkout.read("EthLib/A.lean")

    def test_a_checkout_git_cannot_read_fails_in_either_mode(self):
        for allow in (False, True):
            with tempfile.TemporaryDirectory() as plain:
                checkout, problems, warning = checker.open_checkout(pathlib.Path(plain), self.pinned, allow)
                self.assertIsNone(checkout)
                self.assertIsNone(warning)
                self.assertEqual(len(problems), 1)
                self.assertIn("cannot read the commit of", problems[0])


CONFIG = """module
@[expose] public section
namespace EthLib.Consensus
namespace Config
def mainnet : Config where
  NUMBER_OF_CUSTODY_GROUPS := 128
  -- SAMPLES_PER_SLOT := 9, in a comment
  SAMPLES_PER_SLOT := 8
  SLOTS_PER_EPOCH_ne_zero := by decide

def minimal : Config :=
  { mainnet with
    CONFIG_NAME := "minimal"
    MIN_GENESIS_TIME := 1578009600 }
end Config
end EthLib.Consensus
"""


class ConstantParsing(unittest.TestCase):
    """A pinned value is read strictly: one the checker cannot evaluate fails,
    and only a field a `{ mainnet with ... }` declaration leaves out is
    `mainnet`'s."""

    def problem(self, source: str, declaration: str, field, value: int):
        return checker.constant_problem(source, "EthLib/Consensus/Config.lean", declaration, field, value)

    def test_an_absent_override_inherits_mainnet_through_mainnet_with(self):
        for declaration in ("mainnet", "minimal"):
            self.assertIsNone(self.problem(CONFIG, declaration, "SAMPLES_PER_SLOT", 8))
            self.assertIsNone(self.problem(CONFIG, declaration, "NUMBER_OF_CUSTODY_GROUPS", 128))
        self.assertIn("is 8, the transliteration uses 9", self.problem(CONFIG, "minimal", "SAMPLES_PER_SLOT", 9))

    def test_an_override_the_checker_cannot_evaluate_fails_rather_than_inheriting(self):
        # `(8 : UInt64)` is mainnet's value, and still refused: it is not read.
        for override in ("(9 : UInt64)", "(8 : UInt64)", "SAMPLES", ""):
            source = CONFIG.replace('CONFIG_NAME := "minimal"', f"SAMPLES_PER_SLOT := {override}")
            problem = self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8)
            self.assertIsNotNone(problem, override)
            self.assertIn("cannot read minimal's SAMPLES_PER_SLOT", problem)
        # The field set over two lines: never read as absent, so never mainnet's.
        for split in ("SAMPLES_PER_SLOT :=\n      8", "SAMPLES_PER_SLOT\n      := (9 : UInt64)", "SAMPLES_PER_SLOT\n      := 8"):
            source = CONFIG.replace('CONFIG_NAME := "minimal"', split)
            self.assertIn("cannot read minimal's SAMPLES_PER_SLOT", self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8), split)
        # The field read in another value is not an assignment of it either.
        source = CONFIG.replace('CONFIG_NAME := "minimal"', "MIN_GENESIS_ACTIVE_VALIDATOR_COUNT := SAMPLES_PER_SLOT")
        self.assertIn("cannot read minimal's SAMPLES_PER_SLOT", self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))
        # A readable override is read, not inherited.
        source = CONFIG.replace('CONFIG_NAME := "minimal"', "SAMPLES_PER_SLOT := 2 ^ 4")
        self.assertIn("is 16", self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))

    def test_a_value_continued_on_the_next_line_fails_rather_than_being_read_from_its_first(self):
        # Lean reads `8\n  + 1` as 9: the value is the whole entry, up to the
        # next field, a comma or the closing brace, never its first line alone.
        source = CONFIG.replace('CONFIG_NAME := "minimal"', "SAMPLES_PER_SLOT := 8\n      + 1")
        for pinned in (8, 9):
            self.assertIn(
                "cannot read minimal's SAMPLES_PER_SLOT: SAMPLES_PER_SLOT's value continues past its line",
                self.problem(source, "minimal", "SAMPLES_PER_SLOT", pinned),
            )
        # The same in `mainnet`'s `where` block, which `minimal` then inherits.
        source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "  SAMPLES_PER_SLOT := 8\n    + 1\n")
        for declaration in ("mainnet", "minimal"):
            self.assertIn(
                f"cannot read {declaration}'s SAMPLES_PER_SLOT: SAMPLES_PER_SLOT's value continues past its line",
                self.problem(source, declaration, "SAMPLES_PER_SLOT", 8),
            )
        # A value ends at a comma or the closing brace, on its own line.
        source = CONFIG.replace('CONFIG_NAME := "minimal"', 'SAMPLES_PER_SLOT := 2 ^ 4, CONFIG_NAME := "minimal"')
        self.assertIn("is 16, the transliteration uses 8", self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))
        source = CONFIG.replace("MIN_GENESIS_TIME := 1578009600 }", "SAMPLES_PER_SLOT := 9 }")
        self.assertIn("is 9, the transliteration uses 8", self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))

    def test_a_column_zero_line_inside_the_braces_does_not_end_the_declaration(self):
        # A comment in column 0 inside `{ mainnet with ... }`: the override
        # after it is read, not left out and taken from `mainnet`. A field in
        # column 0 there is indented less than the record's first entry, which
        # Lean does not parse: refused, and still not taken from `mainnet`.
        for inserted in ("-- a comment in column 0\n", "/- a comment\nin column 0 -/\n", ""):
            for indent, expected in (
                ("    ", "is 9, the transliteration uses 8"),
                ("", "cannot read minimal's SAMPLES_PER_SLOT: `SAMPLES_PER_SLOT := 9` is indented less than the first entry"),
            ):
                source = CONFIG.replace(
                    '    CONFIG_NAME := "minimal"\n',
                    f'    CONFIG_NAME := "minimal"\n{inserted}{indent}SAMPLES_PER_SLOT := 9\n',
                )
                self.assertIn(expected, self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8), (inserted, indent))
        # And a column-0 comment in `mainnet`'s `where` block.
        source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "-- a comment in column 0\n  SAMPLES_PER_SLOT := 9\n")
        self.assertIn("is 9, the transliteration uses 8", self.problem(source, "mainnet", "SAMPLES_PER_SLOT", 8))

    def test_only_mainnet_with_inherits(self):
        source = CONFIG.replace("{ mainnet with", "{ sepolia with")
        self.assertIn("minimal does not set SAMPLES_PER_SLOT", self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))
        # `{ mainnet with ... }` has to be the whole value, not a part of it.
        source = CONFIG.replace("MIN_GENESIS_TIME := 1578009600 }", "MIN_GENESIS_TIME := 1578009600 } |>.withSamples")
        self.assertIn("minimal is not `def minimal : TYPE where", self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))
        source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "")
        self.assertIn("mainnet does not set SAMPLES_PER_SLOT", self.problem(source, "mainnet", "SAMPLES_PER_SLOT", 8))
        self.assertIn(
            "cannot read minimal's SAMPLES_PER_SLOT: mainnet does not set SAMPLES_PER_SLOT",
            self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8),
        )

    def test_a_record_passed_through_a_function_is_not_read(self):
        # `|> bumpSamples` after the record, or `bumpSamples` before it, may
        # change any field: the ones the record sets as much as the ones it
        # takes from `mainnet`. So no field is read, whatever the record says.
        record = '{ mainnet with\n    CONFIG_NAME := "minimal"\n    MIN_GENESIS_TIME := 1578009600 }'
        self.assertIn(record, CONFIG)
        sets_both = "{ mainnet with\n    SAMPLES_PER_SLOT := 8\n    NUMBER_OF_CUSTODY_GROUPS := 128\n  }"
        pinned = {"SAMPLES_PER_SLOT": 8, "NUMBER_OF_CUSTODY_GROUPS": 128}
        for written in (sets_both, record):
            # The record as the whole value is read: set or inherited, 8 and 128.
            source = CONFIG.replace(record, written)
            for field, value in pinned.items():
                self.assertIsNone(self.problem(source, "minimal", field, value), (written, field))
            for wrapped in (f"{written} |> bumpSamples", f"bumpSamples {written}", f"bumpSamples <|\n  {written}"):
                source = CONFIG.replace(record, wrapped)
                for field, value in pinned.items():
                    self.assertIn(
                        f"cannot read minimal's {field}: minimal is not `def minimal : TYPE where",
                        self.problem(source, "minimal", field, value),
                        (wrapped, field),
                    )
        # The same for `mainnet` written as a record: refused for itself, and
        # for `minimal`, which takes both fields from it.
        fields = (
            "  NUMBER_OF_CUSTODY_GROUPS := 128\n  -- SAMPLES_PER_SLOT := 9, in a comment\n"
            "  SAMPLES_PER_SLOT := 8\n  SLOTS_PER_EPOCH_ne_zero := by decide\n"
        )
        self.assertIn(f"def mainnet : Config where\n{fields}", CONFIG)
        as_record = "def mainnet : Config :=\n  { NUMBER_OF_CUSTODY_GROUPS := 128\n    SAMPLES_PER_SLOT := 8 }"
        for declaration in ("mainnet", "minimal"):
            source = CONFIG.replace(f"def mainnet : Config where\n{fields}", f"{as_record}\n")
            for field, value in pinned.items():
                self.assertIsNone(self.problem(source, declaration, field, value), (declaration, field))
            source = CONFIG.replace(f"def mainnet : Config where\n{fields}", f"{as_record} |> bumpSamples\n")
            for field, value in pinned.items():
                self.assertIn(
                    f"cannot read {declaration}'s {field}: mainnet is not `def mainnet : TYPE where",
                    self.problem(source, declaration, field, value),
                    (declaration, field),
                )

    def test_a_literal_keeps_its_delimiters_and_blanks_its_contents(self):
        source = "a \"x}\" r#\"y,\"# 'z' -- c\n/- d -/ \"e\nf\""
        self.assertEqual(checker.code_only(source), "a" + " " * 22 + "\n" + " " * 10 + "\n  ")
        self.assertEqual(
            checker.code_only(source, keep_literal_delimiters=True),
            "a \"  \" r#\"  \"# ' '" + " " * 5 + "\n" + " " * 8 + "\" \n \"",
        )
        # The contents cannot pass for code: a `}`, `,` or field inside a
        # string neither closes the record nor sets the field.
        source = CONFIG.replace('CONFIG_NAME := "minimal"', 'CONFIG_NAME := "x } SAMPLES_PER_SLOT := 9, {"')
        self.assertIsNone(self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))
        self.assertIsNone(self.problem(source, "minimal", "MIN_GENESIS_TIME", 1578009600))

    def test_a_literal_around_the_record_or_after_a_value_fails_rather_than_being_blanked(self):
        # A literal before or after `{ mainnet with ... }`, after it on its own
        # line too (indented or in column 0), makes the value something else
        # than the record: no field is read, whether the record sets it
        # (MIN_GENESIS_TIME) or takes it from `mainnet` (SAMPLES_PER_SLOT).
        end = "MIN_GENESIS_TIME := 1578009600 }"
        literals = ('"tag"', 'r#"tag"#', "'a'")
        separators = (" ", "\n  ", "\n")
        changed = [CONFIG.replace(end, f"{end}{separator}{literal}") for literal in literals for separator in separators]
        changed.append(CONFIG.replace("Config :=\n  { mainnet with", 'Config := "tag" { mainnet with'))
        for source in changed:
            for field, value in (("MIN_GENESIS_TIME", 1578009600), ("SAMPLES_PER_SLOT", 8)):
                self.assertIn(
                    f"cannot read minimal's {field}: minimal is not `def minimal : TYPE where",
                    self.problem(source, "minimal", field, value),
                    (source, field),
                )
        # A literal after a value, on its line or the next: the value set in
        # `minimal`, and the one in `mainnet`, which `minimal` takes.
        for literal in literals:
            for separator in (" ", "\n      "):
                source = CONFIG.replace('CONFIG_NAME := "minimal"', f"SAMPLES_PER_SLOT := 8{separator}{literal}")
                self.assertIn(
                    "cannot read minimal's SAMPLES_PER_SLOT",
                    self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8),
                    (literal, separator),
                )
                source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", f"  SAMPLES_PER_SLOT := 8{separator}{literal}\n")
                for declaration in ("mainnet", "minimal"):
                    self.assertIn(
                        f"cannot read {declaration}'s SAMPLES_PER_SLOT",
                        self.problem(source, declaration, "SAMPLES_PER_SLOT", 8),
                        (literal, separator, declaration),
                    )

    def test_only_the_record_s_own_entries_are_read(self):
        # `minimal` sets no SAMPLES_PER_SLOT of its own, so it takes mainnet's
        # (9 here). A record nested in one of its fields, on one line or over
        # several, sets a field of that name for that inner value and not for
        # `minimal`, whatever bracket holds it.
        nine = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "  SAMPLES_PER_SLOT := 9\n")

        def with_entries(text: str) -> str:
            return nine.replace('    CONFIG_NAME := "minimal"\n', f'    CONFIG_NAME := "minimal"\n{text}')

        for nested in (
            "    CUSTODY := { SAMPLES_PER_SLOT := 8 }\n",
            "    CUSTODY := { mainnet with\n      SAMPLES_PER_SLOT := 8 }\n",
            "    CUSTODY := f {\nSAMPLES_PER_SLOT := 8 }\n",
            "    CUSTODY := (SAMPLES_PER_SLOT := 8)\n",
            "    CUSTODY := [SAMPLES_PER_SLOT := 8]\n",
            "    CUSTODY := ⟨SAMPLES_PER_SLOT := 8⟩\n",
            "    CUSTODY := ⦃SAMPLES_PER_SLOT := 8⦄\n",
        ):
            self.assertEqual(checker.config_value(with_entries(nested), "minimal", "SAMPLES_PER_SLOT"), 9, nested)
        # Set by the record itself too: that entry is the value.
        source = with_entries("    SAMPLES_PER_SLOT := 10\n    CUSTODY := { SAMPLES_PER_SLOT := 8 }\n")
        self.assertEqual(checker.config_value(source, "minimal", "SAMPLES_PER_SLOT"), 10)
        # The same in mainnet's `where` block.
        source = nine.replace("  SAMPLES_PER_SLOT := 9\n", "  SAMPLES_PER_SLOT := 9\n  CUSTODY := { SAMPLES_PER_SLOT := 8 }\n")
        self.assertEqual(checker.config_value(source, "mainnet", "SAMPLES_PER_SLOT"), 9)
        # Named at the record's own level other than at the start of an entry
        # (a `let` inside another entry's value): refused, not read.
        entry = "    CUSTODY := let SAMPLES_PER_SLOT := 8\n      1\n"
        with self.assertRaisesRegex(ValueError, "not at the start of an entry"):
            checker.config_value(with_entries(entry), "minimal", "SAMPLES_PER_SLOT")
        # After a `;`, which separates a `where` structure's entries but not a
        # record's: the record is refused before the field is looked for.
        entry = "    CUSTODY := 1; SAMPLES_PER_SLOT := 8\n"
        with self.assertRaisesRegex(ValueError, "has a `;` at its own level"):
            checker.config_value(with_entries(entry), "minimal", "SAMPLES_PER_SLOT")
        # In a `where` structure a `;` starts an entry, and a `,` does not: the
        # entry holding one is refused.
        source = nine.replace("  SAMPLES_PER_SLOT := 9\n", "  CUSTODY := 1; SAMPLES_PER_SLOT := 9\n")
        self.assertEqual(checker.config_value(source, "mainnet", "SAMPLES_PER_SLOT"), 9)
        source = nine.replace("  SAMPLES_PER_SLOT := 9\n", "  CUSTODY := 1, SAMPLES_PER_SLOT := 9\n")
        with self.assertRaisesRegex(ValueError, "has a `,` at its own level"):
            checker.config_value(source, "mainnet", "SAMPLES_PER_SLOT")

    def test_a_field_left_out_is_taken_only_from_a_mainnet_base(self):
        # A record that does not set the field takes it from its base, which
        # has to be `mainnet` alone; any other base is refused, not read.
        for base in ("mainnet, sepolia", "(mainnet)", "mainnet.withSamples", "sepolia", "mainnet |>.bump"):
            source = CONFIG.replace("{ mainnet with", "{ " + base + " with")
            with self.assertRaisesRegex(ValueError, f"base `{re.escape(base)}` is not `mainnet`", msg=base):
                checker.config_value(source, "minimal", "SAMPLES_PER_SLOT")
            # A field the record sets is its own, whatever its base.
            source = source.replace('CONFIG_NAME := "minimal"', "SAMPLES_PER_SLOT := 9")
            self.assertEqual(checker.config_value(source, "minimal", "SAMPLES_PER_SLOT"), 9, base)
        # A record with no base sets only what it sets, a `match ... with` in
        # one of its values being no base.
        for opening in ("{", '{ CONFIG_NAME := match 1 with | _ => "m"\n'):
            source = CONFIG.replace("{ mainnet with", opening)
            with self.assertRaisesRegex(ValueError, "minimal does not set SAMPLES_PER_SLOT", msg=opening):
                checker.config_value(source, "minimal", "SAMPLES_PER_SLOT")
        # mainnet itself takes nothing from a base.
        source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "")
        with self.assertRaisesRegex(ValueError, "mainnet does not set SAMPLES_PER_SLOT"):
            checker.config_value(source, "mainnet", "SAMPLES_PER_SLOT")

    def test_a_field_is_a_whole_identifier_set_once(self):
        source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "  SAMPLES_PER_SLOT_MAX := 8\n")
        self.assertIn("does not set", self.problem(source, "mainnet", "SAMPLES_PER_SLOT", 8))
        source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "  SAMPLES_PER_SLOT := 8\n  SAMPLES_PER_SLOT := 8\n")
        self.assertIn("occurs 2 times", self.problem(source, "mainnet", "SAMPLES_PER_SLOT", 8))
        # A `'` after an identifier character continues that identifier; after
        # a character literal's blanked contents it closes the literal, and the
        # field after it is still an occurrence: in an entry whose left-hand
        # side is no plain name, so refused, not taken from `mainnet`.
        source = CONFIG.replace('CONFIG_NAME := "minimal"', "foo'SAMPLES_PER_SLOT := 9")
        self.assertIsNone(self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))
        source = CONFIG.replace('CONFIG_NAME := "minimal"', "'a'SAMPLES_PER_SLOT := 9")
        self.assertIn(
            "cannot read minimal's SAMPLES_PER_SLOT: an entry of minimal sets `' 'SAMPLES_PER_SLOT`",
            self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8),
        )

    def test_an_entry_that_sets_no_field_by_its_name_is_refused(self):
        # Lean reads `1 := 9` as an update of field 1 by position, so a record
        # holding one may set the field read here without naming it: refused,
        # neither read nor taken from `mainnet`. So is any other left-hand
        # side that is not a plain field name (`toParent.X`, a field of a
        # parent structure).
        for entries in (
            "1 := 9",
            "SAMPLES_PER_SLOT := 8, 2 := 9",
            "2 := 9\n    SAMPLES_PER_SLOT := 8",
            "toParent.SAMPLES_PER_SLOT := 9",
        ):
            source = CONFIG.replace('CONFIG_NAME := "minimal"', entries)
            for field, value in (("SAMPLES_PER_SLOT", 8), ("MIN_GENESIS_TIME", 1578009600)):
                self.assertIn(
                    f"cannot read minimal's {field}: an entry of minimal sets `",
                    self.problem(source, "minimal", field, value),
                    (entries, field),
                )
        # Right after the base's `with`, as `{ mainnet with 1 := 9 }` has it.
        one_line = '{ mainnet with 1 := 9, CONFIG_NAME := "minimal", MIN_GENESIS_TIME := 1578009600 }'
        source = CONFIG.replace('{ mainnet with\n    CONFIG_NAME := "minimal"\n    MIN_GENESIS_TIME := 1578009600 }', one_line)
        with self.assertRaisesRegex(ValueError, r"an entry of minimal sets `1`, not a field by its name"):
            checker.config_value(source, "minimal", "SAMPLES_PER_SLOT")
        # With the next entries on lines of their own, indented less than the
        # first, Lean does not parse the record at all: refused too.
        source = CONFIG.replace("{ mainnet with", "{ mainnet with 1 := 9,")
        with self.assertRaisesRegex(ValueError, r"`CONFIG_NAME := \"       \"` is indented less than the first entry"):
            checker.config_value(source, "minimal", "SAMPLES_PER_SLOT")
        # In `mainnet`'s `where` block: refused for `mainnet`, and for every
        # field `minimal` takes from it, but not for one `minimal` sets itself.
        source = CONFIG.replace("def mainnet : Config where\n", "def mainnet : Config where\n  3 := 9\n")
        for declaration, field in (("mainnet", "SAMPLES_PER_SLOT"), ("minimal", "SAMPLES_PER_SLOT"), ("minimal", "NUMBER_OF_CUSTODY_GROUPS")):
            with self.assertRaisesRegex(ValueError, r"an entry of mainnet sets `3`, not a field by its name", msg=(declaration, field)):
                checker.config_value(source, declaration, field)
        self.assertEqual(checker.config_value(source, "minimal", "MIN_GENESIS_TIME"), 1578009600)

    def test_every_entry_is_a_plain_name_and_its_value(self):
        # Lean reads a field named alone as `X := X`, a value from scope
        # (`{ mainnet with X }`, `toInner.X` too), and `nested[0] := 9` as an
        # update of an element: none sets a field as `FIELD := VALUE`, so the
        # declaration is refused before any field is read, returned or taken
        # from `mainnet`, whether the record sets it (MIN_GENESIS_TIME) or
        # leaves it to `mainnet` (SAMPLES_PER_SLOT).
        record = '{ mainnet with\n    CONFIG_NAME := "minimal"\n    MIN_GENESIS_TIME := 1578009600 }'
        for entry, shown in (
            ("toInner.SAMPLES_PER_SLOT", "`toInner.SAMPLES_PER_SLOT`, has no `:=`"),
            ("SAMPLES_PER_SLOT", "`SAMPLES_PER_SLOT`, has no `:=`"),
            ("toInner.X", "`toInner.X`, has no `:=`"),
            ("X", "`X`, has no `:=`"),
            ("nested[0] := 9", "sets `nested[0]`, not a field by its name"),
            ("nested [0] := 9", "sets `nested [0]`, not a field by its name"),
            ("SAMPLES_PER_SLOT[0] := 9", "sets `SAMPLES_PER_SLOT[0]`, not a field by its name"),
            ("nested(0) := 9", "sets `nested(0)`, not a field by its name"),
        ):
            one_line = f'{{ mainnet with {entry} }}'
            first = f'{{ mainnet with {entry}, MIN_GENESIS_TIME := 1578009600 }}'
            last = f'{{ mainnet with MIN_GENESIS_TIME := 1578009600, {entry} }}'
            own_line = record.replace('CONFIG_NAME := "minimal"', entry)
            for written in (one_line, first, last, own_line):
                source = CONFIG.replace(record, written)
                for field, value in (("SAMPLES_PER_SLOT", 8), ("MIN_GENESIS_TIME", 1578009600)):
                    if field == "MIN_GENESIS_TIME" and written == one_line:
                        continue
                    self.assertIn(
                        f"cannot read minimal's {field}: an entry of minimal{',' if 'no `:=`' in shown else ''} {shown}",
                        self.problem(source, "minimal", field, value),
                        (written, field),
                    )
        # In `mainnet`'s `where` block: refused for `mainnet` and for what
        # `minimal` takes from it.
        for entry in ("  SAMPLES_PER_SLOT\n", "  toInner.SAMPLES_PER_SLOT\n", "  nested[0] := 9\n"):
            source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", f"  SAMPLES_PER_SLOT := 8\n{entry}")
            for declaration in ("mainnet", "minimal"):
                self.assertIn(
                    f"cannot read {declaration}'s SAMPLES_PER_SLOT: an entry of mainnet",
                    self.problem(source, declaration, "SAMPLES_PER_SLOT", 8),
                    (entry, declaration),
                )
        # A record with no entries takes every field from `mainnet`.
        source = CONFIG.replace(record, "{ mainnet with }")
        self.assertIsNone(self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))

    def test_an_entry_with_no_value_or_no_name_is_refused(self):
        # `Y :=` with nothing after it, and a bracket group standing alone as
        # an entry, are no `NAME := VALUE`: the declaration is refused before
        # any field is read, returned or taken from `mainnet`, the fields
        # `minimal` takes from `mainnet` (SAMPLES_PER_SLOT,
        # NUMBER_OF_CUSTODY_GROUPS) included, wherever the entry stands.
        record = '{ mainnet with\n    CONFIG_NAME := "minimal"\n    MIN_GENESIS_TIME := 1578009600 }'
        for written, shown in (
            ("{ mainnet with Y := }", "an entry of minimal, `Y :=`, has no value"),
            ("{ mainnet with Y := -- nothing\n }", "an entry of minimal, `Y :=`, has no value"),
            ("{ mainnet with Y :=, MIN_GENESIS_TIME := 1578009600 }", "an entry of minimal, `Y :=`, has no value"),
            ("{ mainnet with MIN_GENESIS_TIME := 1578009600, Y := }", "an entry of minimal, `Y :=`, has no value"),
            (record.replace('CONFIG_NAME := "minimal"', "Y :="), "an entry of minimal, `Y :=`, has no value"),
            ("{ mainnet with (0) }", "an entry of minimal, `(0)`, has no `:=`"),
            ("{ mainnet with ⟨0⟩ }", "an entry of minimal, `⟨0⟩`, has no `:=`"),
            ("{ mainnet with (0), MIN_GENESIS_TIME := 1578009600 }", "an entry of minimal, `(0)`, has no `:=`"),
            ("{ mainnet with MIN_GENESIS_TIME := 1578009600, (0) }", "an entry of minimal, `(0)`, has no `:=`"),
            ("{ mainnet with MIN_GENESIS_TIME := 1578009600, (a,\n    b) }", "an entry of minimal, `(a, b)`, has no `:=`"),
            (record.replace('CONFIG_NAME := "minimal"', "(0)"), "an entry of minimal, `(0)`, has no `:=`"),
            (record.replace('CONFIG_NAME := "minimal"', "(Y) := 1"), "an entry of minimal sets `(Y)`, not a field by its name"),
            # Indented less than the first entry, which ends the block in Lean.
            ("{ mainnet with\n    MIN_GENESIS_TIME := 1578009600\n  (0) }", "`(0)` is indented less than the first entry"),
        ):
            source = CONFIG.replace(record, written)
            for field, value in (("SAMPLES_PER_SLOT", 8), ("NUMBER_OF_CUSTODY_GROUPS", 128), ("MIN_GENESIS_TIME", 1578009600)):
                problem = self.problem(source, "minimal", field, value)
                self.assertIsNotNone(problem, (written, field))
                self.assertIn(f"cannot read minimal's {field}: {shown}", problem, (written, field))
        # In `mainnet`'s `where` block: refused for `mainnet`, and for every
        # field `minimal` takes from it.
        for entry, shown in (("  Y :=\n", "`Y :=`, has no value"), ("  (0)\n", "`(0)`, has no `:=`")):
            source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", f"  SAMPLES_PER_SLOT := 8\n{entry}")
            for declaration, field, value in (
                ("mainnet", "NUMBER_OF_CUSTODY_GROUPS", 128),
                ("minimal", "SAMPLES_PER_SLOT", 8),
                ("minimal", "NUMBER_OF_CUSTODY_GROUPS", 128),
            ):
                self.assertIn(
                    f"cannot read {declaration}'s {field}: an entry of mainnet, {shown}",
                    self.problem(source, declaration, field, value),
                    (entry, declaration, field),
                )
        # A value that is a bracket group, or spans lines inside one, is still
        # a value, and the entries around it are read.
        source = CONFIG.replace(record, "{ mainnet with Y := (0), Z := [1,\n      2], MIN_GENESIS_TIME := 1578009600 }")
        self.assertIsNone(self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))
        self.assertIsNone(self.problem(source, "minimal", "MIN_GENESIS_TIME", 1578009600))

    def test_a_value_is_its_entry_up_to_the_separator(self):
        # A `where` structure's entries end at `;`: each value is its own.
        source = "def mainnet : Config where X := 8; Y := 4\n"
        self.assertEqual(checker.config_value(source, "mainnet", "X"), 8)
        self.assertEqual(checker.config_value(source, "mainnet", "Y"), 4)
        source = "def mainnet : Config where\n  X := 8; Y := 4\n  Z := 2 ^ 3; W := 1\n"
        for field, value in (("X", 8), ("Y", 4), ("Z", 8), ("W", 1)):
            self.assertEqual(checker.config_value(source, "mainnet", field), value, field)
        # A value runs over the brackets it holds, so `8 (1)` is not read as
        # `8`, nor `8[0]`; the next entry is still read.
        for value in ("8 (1)", "8[0]", "8 ⟨1⟩", "8 {}"):
            source = f"def mainnet : Config where X := {value}; Y := 4\n"
            with self.assertRaisesRegex(ValueError, "is not a literal", msg=value):
                checker.config_value(source, "mainnet", "X")
            self.assertEqual(checker.config_value(source, "mainnet", "Y"), 4, value)
            source = CONFIG.replace('CONFIG_NAME := "minimal"', f"SAMPLES_PER_SLOT := {value}")
            self.assertIn("is not a literal", self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8), value)
        # A `,` separates no `where` entries: the entry holding one is refused.
        source = "def mainnet : Config where X := 8, Y := 4\n"
        with self.assertRaisesRegex(ValueError, "`X := 8, Y := 4`, has a `,` at its own level"):
            checker.config_value(source, "mainnet", "X")

    def test_an_empty_entry_is_refused(self):
        # Lean reads no empty entry: a separator right after the `with` or the
        # `where`, or one right after another (`,,`, `, ,`, `;;`), is a
        # parse error (Lean 4.36). The declaration is refused for the fields it
        # sets and for those it takes from `mainnet` alike, before any is read.
        mainnet = "def mainnet : Config where\n  X := 8\n  Y := 4\n"
        for record, fields in (
            ("{ mainnet with , Y := 1 }", (("X", 8), ("Y", 1))),
            ("{ mainnet with Y := 1,, X := 9 }", (("X", 9), ("Y", 1))),
            ("{ mainnet with Y := 1, , X := 9 }", (("X", 9), ("Y", 1))),
            ("{ mainnet with\n    Y := 1,\n    ,\n    X := 9 }", (("X", 9), ("Y", 1))),
            ("{ , Y := 1 }", (("Y", 1),)),
        ):
            source = f"{mainnet}def minimal : Config :=\n  {record}\n"
            for field, value in fields:
                problem = checker.constant_problem(source, "C.lean", "minimal", field, value)
                self.assertIsNotNone(problem, (record, field))
                self.assertIn(f"cannot read minimal's {field}: ", problem, (record, field))
                self.assertIn("has an empty entry before a", problem, (record, field))
        for where in ("where ; X := 8; Y := 4", "where X := 8;; Y := 4", "where X := 8; ; Y := 4", "where\n  X := 8;\n  ;\n  Y := 4"):
            source = f"def mainnet : Config {where}\ndef minimal : Config := {{ mainnet with Z := 1 }}\n"
            for declaration, field, value in (("mainnet", "X", 8), ("mainnet", "Y", 4), ("minimal", "X", 8)):
                problem = checker.constant_problem(source, "C.lean", declaration, field, value)
                self.assertIsNotNone(problem, (where, declaration, field))
                self.assertIn("has an empty entry before a `;`", problem, (where, declaration, field))
        # One trailing separator is Lean's own, and still read.
        for record in ("{ mainnet with Y := 1, }", "{ mainnet with\n    Y := 1,\n    Z := 2, }"):
            source = f"{mainnet}def minimal : Config :=\n  {record}\n"
            self.assertEqual(checker.config_value(source, "minimal", "Y"), 1, record)
            self.assertEqual(checker.config_value(source, "minimal", "X"), 8, record)
        source = "def mainnet : Config where X := 8; Y := 4;\n"
        self.assertEqual(checker.config_value(source, "mainnet", "X"), 8)
        self.assertEqual(checker.config_value(source, "mainnet", "Y"), 4)

    def test_a_record_s_entries_are_separated_by_commas_alone(self):
        # In a record, `,` is the one separator, so the entries are validated
        # where the field is looked up, and any `;` at its own level refuses
        # the declaration, whatever the value around it: for the field it sets
        # (X) and for the one it takes from `mainnet` (Z) alike, before either
        # is read. Most are parse errors (Lean 4.36: `unexpected token ';'`,
        # or `unknown tactic` for `Y := by exact 1; X := 9`); a `by` block
        # whose tactics a `;` or `<;>` separates, a trailing `;` closing one,
        # and a `let` body after `;` are valid Lean 4.36, but not read here.
        mainnet = "def mainnet : Config where\n  X := 1\n  Y := 2\n  Z := 3\n"
        for record in (
            "{ mainnet with X := 9, Y := 1; }",
            "{ mainnet with X := 9; Y := 1 }",
            "{ mainnet with Y := 1; X := 9 }",
            "{ mainnet with\n    X := 9\n    Y := 1;\n  }",
            "{ mainnet with X := 9, Y := 1,; W := 2 }",
            "{ mainnet with X := 9, Y := 1 ; 2 }",
            "{ mainnet with X := 9, Y := if True then by exact 1 else 2; done }",
            "{ mainnet with Y := by exact 1; X := 9 }",
            "{ mainnet with X := 9, Y := by exact 1;; done }",
            "{ mainnet with X := 9, Y := by ; exact 1 }",
            "{ mainnet with X := 9, Y := by; exact 1 }",
            "{ mainnet with X := 9, Y := by exact 1; done }",
            "{ mainnet with Y := by exact 1; done, X := 9 }",
            "{ mainnet with X := 9, Y := id <| by exact 1; done }",
            "{ mainnet with X := 9, Y := by exact 1 <;> done }",
            "{ mainnet with X := 9, Y := by (exact 1); done }",
            "{ mainnet with X := 9, Y := by exact 1; }",
            "{ mainnet with X := 9, Y := by exact 1;\n  }",
            "{ mainnet with X := 9, Y := let a := 1; a }",
        ):
            source = f"{mainnet}def minimal : Config :=\n  {record}\n"
            for field, value in (("X", 9), ("Z", 3)):
                problem = checker.constant_problem(source, "C.lean", "minimal", field, value)
                self.assertIsNotNone(problem, (record, field))
                self.assertIn(f"cannot read minimal's {field}: an entry of minimal, `", problem, (record, field))
                self.assertIn("has a `;` at its own level", problem, (record, field))
        # A `;` in the base, before the `with`, is in no entry and refuses the
        # declaration all the same (Lean 4.36: `unexpected token ';'`).
        source = f"{mainnet}def minimal : Config :=\n  {{ mainnet; with X := 9 }}\n"
        for field, value in (("X", 9), ("Z", 3)):
            problem = checker.constant_problem(source, "C.lean", "minimal", field, value)
            self.assertIsNotNone(problem, field)
            self.assertIn(f"cannot read minimal's {field}: the base of minimal has a `;` at its own level", problem, field)
        # A `;` inside a bracket group is that group's, not the record's: Lean
        # 4.36 reads `{ mainnet with X := 9, Y := (by exact 1; done) }` as
        # X = 9, Z = 3 (mainnet's), and so does the checker. Y's value is no
        # literal, so Y itself is refused.
        source = f"{mainnet}def minimal : Config :=\n  {{ mainnet with X := 9, Y := (by exact 1; done) }}\n"
        self.assertEqual(checker.config_value(source, "minimal", "X"), 9)
        self.assertEqual(checker.config_value(source, "minimal", "Z"), 3)
        with self.assertRaisesRegex(ValueError, "is not a literal"):
            checker.config_value(source, "minimal", "Y")

    def test_a_where_structure_s_entries_are_separated_by_semicolons_alone(self):
        # In a `where` structure, `;` is the one separator: `X := 9,` above
        # `W := 2` is a parse error (Lean 4.36). An entry holding a `,` at its
        # own level is refused, a value Lean reads with one (`∀ x, p`) too,
        # for `mainnet`'s own fields (W) and for the fields `minimal` takes
        # from it (Z) alike, before any is read.
        for entries in (
            "X := 9,\n  W := 2",
            "X := 9,,\n  W := 2",
            "X := 9, 1\n  W := 2",
            "X := 9, 2 := 3\n  W := 2",
            "X := 9, Y :=\n  W := 2",
            "X := 9, , W := 2; Y := 1",
            "P := ∀ x, x = x\n  W := 2",
            "W := 2\n  , X := 9",
        ):
            source = f"def mainnet : Config where\n  {entries}\n  Z := 3\ndef minimal : Config := {{ mainnet with V := 1 }}\n"
            for declaration, field, value in (("mainnet", "W", 2), ("mainnet", "Z", 3), ("minimal", "Z", 3)):
                problem = checker.constant_problem(source, "C.lean", declaration, field, value)
                self.assertIsNotNone(problem, (entries, declaration, field))
                self.assertIn(f"cannot read {declaration}'s {field}: an entry of mainnet, `", problem, (entries, declaration, field))
                self.assertIn("has a `,` at its own level", problem, (entries, declaration, field))
        # A `,` inside a bracket group is that group's, not the structure's.
        source = "def mainnet : Config where\n  P := (1, 2)\n  W := 2\n  Z := 3\ndef minimal : Config := { mainnet with V := 1 }\n"
        self.assertEqual(checker.config_value(source, "mainnet", "W"), 2)
        self.assertEqual(checker.config_value(source, "minimal", "Z"), 3)

    def test_a_bracket_closes_only_its_own_kind(self):
        # Lean closes a bracket only with its own kind (`{ mainnet with Y := 1 ]`
        # is a parse error, Lean 4.36), so brackets are paired, not counted:
        # a count takes `{ ... ]` for a closed record. Refused for the field
        # the record sets and for those it takes from `mainnet` alike.
        mainnet = "def mainnet : Config where\n  X := 8\n  Y := 4\n"
        for record in (
            "{ mainnet with Y := 1 ]",
            "{ mainnet with Y := (1] }",
            "{ mainnet with Y := ⟨1) }",
            "{ mainnet with Y := 1 )\n  }",
            "{ mainnet with Y := [1⦄ }",
        ):
            source = f"{mainnet}def minimal : Config :=\n  {record}\n"
            for field, value in (("Y", 1), ("X", 8)):
                problem = checker.constant_problem(source, "C.lean", "minimal", field, value)
                self.assertIsNotNone(problem, (record, field))
                self.assertIn(f"cannot read minimal's {field}: `minimal`, line 5: `", problem, (record, field))
                self.assertRegex(problem, r"`.` closes `.`, which only `.` closes", (record, field))
        # In a `where` structure: refused for every field, the ones `minimal`
        # takes from it included.
        source = "def mainnet : Config where\n  X := (8]\n  Y := 4\ndef minimal : Config := { mainnet with Z := 1 }\n"
        for declaration, field, value in (("mainnet", "X", 8), ("mainnet", "Y", 4), ("minimal", "Y", 4)):
            problem = checker.constant_problem(source, "C.lean", declaration, field, value)
            self.assertIsNotNone(problem, (declaration, field))
            self.assertIn("`mainnet`, line 2: `]` closes `(`, which only `)` closes", problem, (declaration, field))
        # Each reader pairs them on its own too, whatever reached it.
        with self.assertRaisesRegex(ValueError, re.escape("`]` closes `{`, which only `}` closes")):
            checker.closing_bracket("{ mainnet with Y := 1 ]", 0)
        with self.assertRaisesRegex(ValueError, re.escape("`]` closes `(`, which only `)` closes")):
            checker.outer_level(" mainnet with Y := (1] ")
        with self.assertRaisesRegex(ValueError, re.escape("`)` closes no bracket")):
            checker.outer_level(" Y := 1 ) ")
        with self.assertRaisesRegex(ValueError, re.escape("`⟨` never closes")):
            checker.outer_level(" Y := ⟨1 ")
        with self.assertRaisesRegex(LookupError, re.escape("`x`, line 2: `}` closes `[`, which only `]` closes")):
            checker.declaration_text("def x := [1,\n  2}\n", "x")
        # Pairs of every kind still close, nested or not.
        text = "{ a (b [c] ⟨d⟩ ⦃e⦄) {f} }"
        self.assertEqual(checker.closing_bracket(text, 0), len(text) - 1)
        self.assertEqual(checker.closing_bracket(text, 4), text.index(")"))
        self.assertIsNone(checker.closing_bracket("{ a (b) ", 0))
        self.assertEqual(checker.outer_level(" X := (a [b]) ⟨c⟩, Y := 2 "), " X :=" + " " * 8 + " " + " " * 3 + ", Y := 2 ")
        # An attribute list closed on the keyword's line leaves its `]` there:
        # nothing is open for it to mismatch, and the declaration is read.
        source = "@[simp,\n  reducible] def x := (1)\n"
        self.assertEqual(checker.declaration_text(source, "x"), "  reducible] def x := (1)")

    def test_a_left_hand_side_is_read_across_line_breaks(self):
        # Lean reads an entry's left-hand side, `NAME(.NAME)*`, across line
        # breaks whatever the columns: `nested.` with `X := 9` on the next line
        # sets `nested.X`, not `X`. Refused, in a `{ mainnet with ... }` record
        # and in a `where` structure alike, for every field, before any is read.
        record = CONFIG.replace('    CONFIG_NAME := "minimal"\n', "    nested.\n    SAMPLES_PER_SLOT := 9\n")
        inline = CONFIG.replace(
            'def minimal : Config :=\n  { mainnet with\n    CONFIG_NAME := "minimal"\n',
            "def minimal : Config := { mainnet with\n    nested.\n    SAMPLES_PER_SLOT := 9\n",
        )
        for source in (record, inline):
            for field, value in (("SAMPLES_PER_SLOT", 9), ("MIN_GENESIS_TIME", 1578009600), ("NUMBER_OF_CUSTODY_GROUPS", 128)):
                self.assertIn(
                    f"cannot read minimal's {field}: an entry of minimal sets `nested. SAMPLES_PER_SLOT`, not a field by its name",
                    self.problem(source, "minimal", field, value),
                )
        where = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "  nested.\n  SAMPLES_PER_SLOT := 8\n")
        self.assertIn(
            "cannot read mainnet's SAMPLES_PER_SLOT: an entry of mainnet sets `nested. SAMPLES_PER_SLOT`",
            self.problem(where, "mainnet", "SAMPLES_PER_SLOT", 8),
        )
        # `minimal` leaves the field to `mainnet`, which is refused there.
        self.assertIn(
            "cannot read minimal's SAMPLES_PER_SLOT: an entry of mainnet sets `nested. SAMPLES_PER_SLOT`",
            self.problem(where, "minimal", "SAMPLES_PER_SLOT", 8),
        )
        where = CONFIG.replace("def mainnet : Config where\n", "def mainnet : Config where\n  nested.\n  SAMPLES_PER_SLOT := 9\n").replace(
            "  SAMPLES_PER_SLOT := 8\n", ""
        )
        self.assertIn(
            "an entry of mainnet sets `nested. SAMPLES_PER_SLOT`, not a field by its name",
            self.problem(where, "mainnet", "NUMBER_OF_CUSTODY_GROUPS", 128),
        )
        # The same with the `.` starting the next line instead, and with the
        # name on a line indented further, where Lean reads it as a binder
        # (`nested X := 9` sets `nested`).
        for entries in ("    nested\n    .SAMPLES_PER_SLOT := 9\n", "    nested\n      SAMPLES_PER_SLOT := 9\n"):
            source = CONFIG.replace('    CONFIG_NAME := "minimal"\n', entries)
            for field, value in (("SAMPLES_PER_SLOT", 9), ("MIN_GENESIS_TIME", 1578009600)):
                problem = self.problem(source, "minimal", field, value)
                self.assertIn(f"cannot read minimal's {field}:", problem, entries)
                if field == "MIN_GENESIS_TIME":
                    self.assertIn("an entry of minimal sets `nested", problem, entries)
        source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "  nested\n    SAMPLES_PER_SLOT := 8\n")
        self.assertIn(
            "an entry of mainnet sets `nested SAMPLES_PER_SLOT`, not a field by its name",
            self.problem(source, "mainnet", "SAMPLES_PER_SLOT", 8),
        )
        # In the column of the first entry, after a field named alone (`nested`
        # for `nested := nested`, a value from scope), it is an entry of its
        # own; the one named alone refuses the declaration, so neither is read.
        source = CONFIG.replace('    CONFIG_NAME := "minimal"\n', "    nested\n    SAMPLES_PER_SLOT := 9\n")
        with self.assertRaisesRegex(ValueError, "an entry of minimal, `nested`, has no `:=`"):
            checker.config_value(source, "minimal", "SAMPLES_PER_SLOT")
        source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "  nested\n  SAMPLES_PER_SLOT := 9\n")
        with self.assertRaisesRegex(ValueError, "an entry of mainnet, `nested`, has no `:=`"):
            checker.config_value(source, "mainnet", "SAMPLES_PER_SLOT")

    def test_identifiers_are_lean_s(self):
        # A field name is one of Lean's identifiers (isIdFirst, then isIdRest):
        # `℘SAMPLES_PER_SLOT` is another field, `жSAMPLES_PER_SLOT` is not one
        # (`ж` is no identifier character to Lean), so the entry it starts sets
        # no field by its name.
        source = CONFIG.replace('CONFIG_NAME := "minimal"', "℘SAMPLES_PER_SLOT := 9")
        self.assertIsNone(self.problem(source, "minimal", "SAMPLES_PER_SLOT", 8))
        source = CONFIG.replace('CONFIG_NAME := "minimal"', "жSAMPLES_PER_SLOT := 9")
        self.assertIn(
            "an entry of minimal sets `жSAMPLES_PER_SLOT`, not a field by its name",
            self.problem(source, "minimal", "SAMPLES_PER_SLOT", 9),
        )
        for name in ("SAMPLES_PER_SLOT", "℘x", "x₁", "ℓ'!?", "_x", "αβ"):
            self.assertTrue(checker.FIELD_NAME.fullmatch(name), name)
        for name in ("1x", "жx", "x.y", "λx", "₁x", "!x"):
            self.assertFalse(checker.FIELD_NAME.fullmatch(name), name)

    def test_literals(self):
        for text, value in (("8", 8), ("2 ^ 5", 32), ("2 ^ 0 * 10 ^ 9", 10**9), ("2 ^ 64 - 1", 2**64 - 1), ("3 - 3", 0)):
            self.assertEqual(checker.eval_integer(text), value, text)
        for text in ("", "(9 : UInt64)", "0x10", "2 ^", "FAR_FUTURE_EPOCH", "1.5", "-1", "1 - 2"):
            with self.assertRaises(ValueError, msg=text):
                checker.eval_integer(text)

    def test_a_declaration_s_own_value(self):
        source = "namespace EthLib.Consensus\ndef FAR_FUTURE_EPOCH : Epoch := UInt64.ofNat (2 ^ 64 - 1)\nend EthLib.Consensus\n"
        self.assertIsNone(checker.constant_problem(source, "C.lean", "FAR_FUTURE_EPOCH", None, 2**64 - 1))
        for wrong in (
            "UInt64.ofNat (2 ^ 64)",
            "UInt64.ofNat (2 ^ 64 - 1 : Nat)",
            "UInt64.max",
            'UInt64.ofNat (2 ^ 64 - 1) "tag"',
            "UInt64.ofNat (2 ^ 64 - 1)\n  'a'",
            'UInt64.ofNat (2 ^ 64 - 1)\nr#"tag"#',
        ):
            changed = source.replace("UInt64.ofNat (2 ^ 64 - 1)", wrong)
            self.assertIn("cannot read FAR_FUTURE_EPOCH", checker.constant_problem(changed, "C.lean", "FAR_FUTURE_EPOCH", None, 2**64 - 1))
        for value in ('8 "tag"', 'r#"tag"# 8', "8 'a'"):
            changed = f"def X : Nat := {value}\n"
            self.assertIn("cannot read X", checker.constant_problem(changed, "C.lean", "X", None, 8), value)


class DeclarationLookup(unittest.TestCase):
    def test_a_symbol_follows_namespaces_and_skips_comments(self):
        source = """module
/-- Not a scope:
end
namespace Bogus
def consensus := 0 -/
namespace EthLib.Base.Fork
def consensus (fork : Fork) : Fork :=
  fork
end EthLib.Base.Fork
namespace Other
private
def consensus := 1
end Other
"""
        self.assertEqual(checker.declaration_text(source, "Fork.consensus"), "def consensus (fork : Fork) : Fork :=\n  fork")
        self.assertEqual(checker.declaration_text(source, "Other.consensus"), "def consensus := 1")
        with self.assertRaisesRegex(LookupError, "ambiguous"):
            checker.declaration_text(source, "consensus")
        with self.assertRaisesRegex(LookupError, "no declaration"):
            checker.declaration_text(source, "Bogus.consensus")

    def test_a_declaration_ends_at_the_next_code_in_column_0_outside_brackets(self):
        source = """def f : Config :=
  { mainnet with
-- column 0, inside the braces
X := 1
  }
/-- The next declaration's doc comment,
  over two lines. -/
def g := 2
"""
        self.assertEqual(
            checker.declaration_text(source, "f"),
            "def f : Config :=\n  { mainnet with\n-- column 0, inside the braces\nX := 1\n  }",
        )
        with self.assertRaisesRegex(LookupError, "brackets"):
            checker.declaration_text("def f := (1\ndef g := 2\n", "f")
        # A line holding only a literal is part of the declaration, in column 0
        # too, and does not end it; a comment line after it is not.
        for line in ('  "x"', '"x"', "  'x'", 'r#"x"#'):
            source = f"def f := 1\n{line}\n-- c\ndef g := 2\n"
            self.assertEqual(checker.declaration_text(source, "f"), f"def f := 1\n{line}")
            source = f"def f :=\n{line}\n  1\ndef g := 2\n"
            self.assertEqual(checker.declaration_text(source, "f"), f"def f :=\n{line}\n  1")


def rows(component: str) -> dict:
    """The rows of the real vectors file that name a `case`, by it."""
    return {
        fields["case"]: dict(fields)
        for _, kind, fields in checker.read_vectors()
        if kind == component and "case" in fields
    }


class DifferenceReasons(unittest.TestCase):
    """A row where ethlambda answers otherwise names a reason its inputs fit,
    and an answer that differs."""

    def test_the_vectors_file_passes(self):
        for _, component, fields in checker.read_vectors():
            self.assertEqual(checker.check_vector(component, fields), [], fields.get("case"))

    def test_a_refinement_has_to_fit_its_row(self):
        disconnect = rows("may_disconnect")
        admitted = disconnect["other_digest_admitted_beside_this_one"]
        no_fork = disconnect["neither_side_has_a_fork_ahead_at_the_last_epoch"]
        self.assertEqual(checker.refinement_problems(admitted), [])
        self.assertEqual(checker.refinement_problems(no_fork), [])
        for fields, reason in ((admitted, "no_fork_ahead"), (no_fork, "also_admitted")):
            swapped = {**fields, "refinement": reason}
            self.assertIn("does not fit the row's inputs", " ".join(checker.check_vector("may_disconnect", swapped)))
        other_neighbour = {**admitted, "also_admitted": "0x0a0a0a0a"}
        self.assertIn("does not fit", " ".join(checker.refinement_problems(other_neighbour)))
        unknown = {**admitted, "refinement": "policy"}
        self.assertIn("no reason this file knows", " ".join(checker.check_vector("may_disconnect", unknown)))
        # `also_admitted` is about a peer on another digest: on a row whose
        # peer shares this node's digest it fits nothing, even with that
        # digest named as admitted. Every answer of the row still holds.
        relabeled = {**no_fork, "also_admitted": "0x01020304", "refinement": "also_admitted"}
        self.assertEqual(checker.fork_id(relabeled["local"])[0], checker.fork_id(relabeled["remote"])[0])
        self.assertEqual(checker.digest_or_none(relabeled["also_admitted"]), checker.fork_id(relabeled["remote"])[0])
        self.assertEqual(
            checker.check_vector("may_disconnect", relabeled),
            ["`refinement=also_admitted` does not fit the row's inputs"],
        )

    def test_an_ethlambda_field_the_file_does_not_define_is_refused(self):
        enr = rows("enr_fork_id")
        for fields in (enr["at_gloas_nothing_ahead"], enr["gloas_without_fulu_after_gloas"]):
            self.assertIn(
                "`ethlambda_next_epoch` is no answer the file defines for `enr_fork_id`",
                checker.check_vector("enr_fork_id", {**fields, "ethlambda_next_epoch": "1"}),
            )
        # Only `enr_fork_id` rows carry `ethlambda_` answers; `may_disconnect`'s
        # own `ethlambda` field is no such answer.
        admitted = rows("may_disconnect")["other_digest_admitted_beside_this_one"]
        self.assertEqual(checker.check_vector("may_disconnect", admitted), [])
        self.assertIn(
            "`ethlambda_nfd` is no answer the file defines for `may_disconnect`",
            checker.check_vector("may_disconnect", {**admitted, "ethlambda_nfd": "none"}),
        )

    def test_a_divergence_has_to_fit_its_row_and_differ(self):
        enr = rows("enr_fork_id")

        def problems(fields):
            return " ".join(checker.check_vector("enr_fork_id", fields))

        unreachable = enr["fulu_unscheduled_at_the_last_epoch"]
        out_of_order = enr["gloas_without_fulu_after_gloas"]
        self.assertEqual(problems(unreachable), "")
        self.assertEqual(problems(out_of_order), "")
        # An `ethlambda_` answer that is EthLib's own.
        self.assertIn("repeats EthLib's answer", problems({**out_of_order, "ethlambda_nfd": out_of_order["nfd"]}))
        self.assertIn(
            "repeats EthLib's answer", problems({**unreachable, "ethlambda_next_fork": unreachable["next_fork"]})
        )
        # A reason that does not fit, or does not cover the field.
        self.assertIn("does not fit", problems({**out_of_order, "divergence": "unreachable_epoch"}))
        self.assertIn("does not fit", problems({**unreachable, "divergence": "fulu_unscheduled"}))
        self.assertIn(
            "covers no other `next_fork`",
            problems({**out_of_order, "ethlambda_next_fork": "fulu"}),
        )
        self.assertIn("no reason this file knows", problems({**out_of_order, "divergence": "policy"}))
        # One without the other.
        no_reason = {key: value for key, value in out_of_order.items() if key != "divergence"}
        self.assertIn("come together", problems(no_reason))
        agreeing = enr["at_gloas_nothing_ahead"]
        self.assertIn("come together", problems({**agreeing, "divergence": "unreachable_epoch"}))


class CheckoutFiles(unittest.TestCase):
    """A file is read only as a regular file, of its blob's size, reached
    through no symbolic link below the root, and a FIFO is refused without
    being waited on."""

    def setUp(self):
        self.repo = ScratchRepo(self)
        self.repo.write("EthLib/A.lean", LEAN)
        self.repo.write("cases/one/meta.yaml", "result: [1]\n")
        os.symlink("A.lean", self.repo.root / "EthLib" / "Link.lean")
        self.pinned = self.repo.commit("pin")
        self.checkout, problems, _ = checker.open_checkout(self.repo.root, self.pinned, False)
        self.assertEqual(problems, [])
        elsewhere = tempfile.TemporaryDirectory()
        self.addCleanup(elsewhere.cleanup)
        self.elsewhere = pathlib.Path(elsewhere.name)

    def test_a_symbolic_link_is_refused_even_to_identical_bytes(self):
        self.assertEqual(self.checkout.read("EthLib/A.lean"), LEAN)
        # The file itself, swapped for a link to a copy of its own bytes.
        copy = self.elsewhere / "A.lean"
        copy.write_text(LEAN)
        target = self.repo.root / "EthLib" / "A.lean"
        target.unlink()
        target.symlink_to(copy)
        with self.assertRaisesRegex(checker.CheckoutError, "through no symbolic link"):
            self.checkout.read("EthLib/A.lean")
        target.unlink()
        target.write_text(LEAN)
        self.assertEqual(self.checkout.read("EthLib/A.lean"), LEAN)
        # A directory on the way, swapped for a link to a copy of it.
        (self.elsewhere / "EthLib").mkdir()
        (self.elsewhere / "EthLib" / "A.lean").write_text(LEAN)
        (self.repo.root / "EthLib").rename(self.repo.root / "moved-ethlib")
        (self.repo.root / "EthLib").symlink_to(self.elsewhere / "EthLib")
        with self.assertRaisesRegex(checker.CheckoutError, "through no symbolic link"):
            self.checkout.read("EthLib/A.lean")
        # A listed directory swapped for a link.
        (self.elsewhere / "cases").mkdir()
        (self.elsewhere / "cases" / "one").mkdir()
        (self.repo.root / "cases").rename(self.repo.root / "moved-cases")
        (self.repo.root / "cases").symlink_to(self.elsewhere / "cases")
        with self.assertRaisesRegex(checker.CheckoutError, "through no symbolic link"):
            self.checkout.names("cases")

    def test_a_committed_symbolic_link_is_no_file(self):
        with self.assertRaisesRegex(checker.CheckoutError, "a blob of mode 120000 .* not a regular file"):
            self.checkout.read("EthLib/Link.lean")
        with self.assertRaisesRegex(checker.CheckoutError, "a tree of mode 040000 .* not a regular file"):
            self.checkout.read("EthLib")
        with self.assertRaisesRegex(checker.CheckoutError, "not a directory"):
            self.checkout.names("EthLib/A.lean")

    def test_a_fifo_or_a_directory_is_refused_without_blocking(self):
        target = self.repo.root / "EthLib" / "A.lean"
        for replace in (lambda: os.mkfifo(target), lambda: target.mkdir()):
            target.unlink()
            replace()
            outcome = []

            def read():
                try:
                    self.checkout.read("EthLib/A.lean")
                except checker.CheckoutError as error:
                    outcome.append(str(error))

            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            reader.join(timeout=10)
            self.assertFalse(reader.is_alive(), "the read waited on the file")
            self.assertEqual(len(outcome), 1)
            self.assertIn("not a regular file", outcome[0])
            if target.is_dir():
                target.rmdir()
            else:
                target.unlink()
            target.write_text(LEAN)

    def test_a_size_change_is_refused_and_no_more_than_one_byte_past_it_is_read(self):
        target = self.repo.root / "EthLib" / "A.lean"
        target.write_text(LEAN + "-- a comment\n")
        with self.assertRaisesRegex(checker.CheckoutError, r"is \d+ bytes and its blob .* the working tree changed it"):
            self.checkout.read("EthLib/A.lean")

    def test_a_path_that_is_not_plain_is_refused_before_it_is_opened(self):
        with mock.patch.object(checker, "git", side_effect=AssertionError("git ran")):
            for path in ("../A.lean", "/etc/passwd", "EthLib//A.lean", "EthLib/./A.lean", "EthLib/A\0.lean", ""):
                with self.assertRaises(checker.CheckoutError, msg=path):
                    self.checkout.open_below_root(path, os.O_RDONLY)

    def test_git_selection_variables_in_the_environment_are_ignored(self):
        """A `GIT_DIR` or `GIT_WORK_TREE` the caller exported would point git at
        another repository, and a `GIT_TEMPLATE_DIR` or `GIT_DEFAULT_HASH`
        would give a scratch repository hooks or another object format; every
        command here runs without them."""
        templates = self.elsewhere / "templates"
        (templates / "hooks").mkdir(parents=True)
        hook = templates / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        hostile = {
            "GIT_DIR": "/nonexistent",
            "GIT_WORK_TREE": "/nonexistent",
            "GIT_INDEX_FILE": "/nonexistent/index",
            "GIT_OBJECT_DIRECTORY": "/nonexistent/objects",
            "GIT_COMMON_DIR": "/nonexistent",
            "GIT_CONFIG_PARAMETERS": "'core.bare=true'",
            "GIT_GLOB_PATHSPECS": "1",
            "GIT_TEMPLATE_DIR": str(templates),
            "GIT_DEFAULT_HASH": "sha256",
        }
        with mock.patch.dict(os.environ, hostile):
            repo = ScratchRepo(self)
            repo.write("EthLib/A.lean", LEAN)
            pinned = repo.commit("pin")
            checkout, problems, warning = checker.open_checkout(repo.root, pinned, False)
            self.assertEqual((problems, warning), ([], None))
            self.assertEqual(checkout.read("EthLib/A.lean"), LEAN)
            self.assertEqual(checkout.names("EthLib"), ["A.lean"])


MANIFEST_TEXT = (checker.MANIFEST).read_text()


class ManifestValidation(unittest.TestCase):
    """The manifest is read as TOML and validated, with every path the script
    reads, before anything in the checkout is touched."""

    def test_the_real_manifest_passes(self):
        commit, problems = checker.manifest_problems(MANIFEST_TEXT)
        self.assertEqual(problems, [])
        self.assertRegex(commit, r"^[0-9a-f]{40}$")
        self.assertEqual(checker.own_path_problems(), [])

    def test_a_malformed_manifest_is_refused(self):
        entry = '[[reference]]\nref = "{ref}"\nkind = "def"\nrole = "spec"\ninvariants = ["NET-001"]\nsummary = "s"\n'
        good_commit = "762332b7c3775b69d6207a2823232f6b5464044e"

        def manifest(schema="1", commit=good_commit, ref="EthLib/A.lean#f", extra=""):
            return f'schema = {schema}\nethlib_commit = "{commit}"\n{extra}' + entry.format(ref=ref)

        self.assertEqual(checker.manifest_problems(manifest()), (good_commit, []))
        cases = {
            "not TOML": manifest() + "ethlib_commit = [\n",
            "schema 2": manifest(schema="2"),
            "schema true": manifest(schema="true"),
            "a short commit": manifest(commit="762332b7"),
            "an uppercase commit": manifest(commit=good_commit.upper()),
            "an unknown key": manifest(extra='pinned_by = "x"\n'),
            "an absolute path": manifest(ref="/EthLib/A.lean#f"),
            "a parent component": manifest(ref="EthLib/../A.lean#f"),
            "an empty component": manifest(ref="EthLib//A.lean#f"),
            "a NUL": manifest(ref="EthLib/A\\u0000.lean#f"),
            "a C1 control": manifest(ref="EthLib/A\\u0080.lean#f"),
            "not a Lean file": manifest(ref="EthLib/A.txt#f"),
            "no symbol": manifest(ref="EthLib/A.lean"),
        }
        for what, text in cases.items():
            commit, problems = checker.manifest_problems(text)
            self.assertIsNone(commit, what)
            self.assertNotEqual(problems, [], what)
        extra_field = manifest().replace('summary = "s"', 'summary = "s"\nnote = "x"')
        self.assertIn("not ['invariants', 'kind', 'ref', 'role', 'summary']", " ".join(checker.manifest_problems(extra_field)[1]))

    def test_every_field_of_every_reference_is_checked_before_the_checkout(self):
        good_commit = "762332b7c3775b69d6207a2823232f6b5464044e"
        head = f'schema = 1\nethlib_commit = "{good_commit}"\n'

        def entry(ref='"EthLib/A.lean#f"', kind='"def"', role='"spec"', invariants='["NET-001"]', summary='"s"'):
            return (
                f"[[reference]]\nref = {ref}\nkind = {kind}\nrole = {role}\n"
                f"invariants = {invariants}\nsummary = {summary}\n"
            )

        theorem = entry(ref='"EthLib/B.lean#t"', kind='"theorem"', role='"proof"', invariants='["NET-001", "NET-002"]')
        self.assertEqual(checker.manifest_problems(head + entry() + theorem), (good_commit, []))
        cases = {
            "a numeric role": (head + entry(role="123"), "role"),
            "an unknown role": (head + entry(role='"lemma"'), "role"),
            "a theorem as a spec": (head + entry(kind='"theorem"'), "a theorem is a proof"),
            "a definition as a proof": (head + entry(role='"proof"'), "a theorem is a proof"),
            "an unknown kind": (head + entry(kind='"lemma"'), "kind"),
            "a list for a kind": (head + entry(kind='["def"]'), "kind"),
            "a reference listed twice": (head + entry() + entry(), "twice"),
            "a numeric reference": (head + entry(ref="7"), "is no string"),
            "a C1 control in the path": (head + entry(ref='"EthLib/A\\u0080.lean#f"'), "is not shaped <path>.lean#<symbol>"),
            "no invariant": (head + entry(invariants="[]"), "invariants"),
            "an invariant twice": (head + entry(invariants='["NET-001", "NET-001"]'), "invariants"),
            "an empty invariant": (head + entry(invariants='[""]'), "invariants"),
            "a numeric invariant": (head + entry(invariants="[1]"), "invariants"),
            "invariants as a string": (head + entry(invariants='"NET-001"'), "invariants"),
            "a blank summary": (head + entry(summary='" \\t "'), "summary"),
            "a numeric summary": (head + entry(summary="5"), "summary"),
            "an unknown top-level key": (head + 'pinned_by = "x"\n' + entry(), "keys the schema does not define"),
            "a float schema": (head.replace("schema = 1", "schema = 1.0") + entry(), "schema"),
            "no reference": (head, "no [[reference]]"),
            "an empty reference list": (head + "reference = []\n", "no [[reference]]"),
            "a reference that is no table": (head + 'reference = ["EthLib/A.lean#f"]\n', "not ['invariants'"),
        }
        vectors = checker.read_vectors()
        for what, (text, needle) in cases.items():
            commit, problems = checker.manifest_problems(text)
            self.assertIsNone(commit, what)
            self.assertIn(needle, " ".join(problems), what)
            with tempfile.TemporaryDirectory() as root, mock.patch.object(
                checker, "open_checkout", side_effect=AssertionError("the checkout was opened")
            ), mock.patch.object(checker, "git", side_effect=AssertionError("git ran")):
                problems, warning, counts = checker.checkout_problems(pathlib.Path(root), text, vectors, False)
            self.assertIn(needle, " ".join(problems), what)
            self.assertEqual((warning, counts), (None, {"fingerprints": 0, "constants": 0, "anchors": 0}), what)

    def test_a_path_refuses_the_control_characters_rust_refuses(self):
        # `relative_path_problem` in `soundness/src/lib.rs` refuses what
        # `char::is_control` answers yes for, the Cc category: U+0000 to
        # U+001F and U+007F to U+009F, C1 included. A line separator is Zl, so
        # neither side refuses it.
        for code in range(0x3000):
            char = chr(code)
            expected = code < 0x20 or 0x7F <= code <= 0x9F or char == "\\"
            refused = checker.relative_path_problem(f"EthLib/A{char}.lean") is not None
            self.assertEqual(refused, expected, hex(code))
        self.assertIn("control character", checker.relative_path_problem("EthLib/A\u0080.lean"))

    def test_nothing_in_the_checkout_is_read_before_the_manifest_passes(self):
        bad = MANIFEST_TEXT.replace('ref = "EthLib/', 'ref = "../EthLib/', 1)
        vectors = checker.read_vectors()
        with tempfile.TemporaryDirectory() as root, mock.patch.object(
            checker, "open_checkout", side_effect=AssertionError("the checkout was opened")
        ), mock.patch.object(checker, "git", side_effect=AssertionError("git ran")):
            problems, warning, counts = checker.checkout_problems(pathlib.Path(root), bad, vectors, False)
        self.assertIsNone(warning)
        self.assertEqual(counts, {"fingerprints": 0, "constants": 0, "anchors": 0})
        self.assertIn("is not shaped <path>.lean#<symbol>", " ".join(problems))
        # One of the script's own paths, malformed, stops it the same way.
        with mock.patch.dict(checker.PORTED, {"EthLib/../Escape.lean#f": "0" * 64}), tempfile.TemporaryDirectory() as root:
            with mock.patch.object(checker, "open_checkout", side_effect=AssertionError("the checkout was opened")):
                problems, _, _ = checker.checkout_problems(pathlib.Path(root), MANIFEST_TEXT, vectors, False)
        self.assertIn("EthLib/../Escape.lean#f", " ".join(problems))

    def test_a_pin_that_is_no_full_commit_runs_no_git(self):
        with mock.patch.object(checker, "git", side_effect=AssertionError("git ran")):
            for pinned in ("--help", "762332b7", "762332B7C3775B69D6207A2823232F6B5464044E"):
                checkout, problems, warning = checker.open_checkout(pathlib.Path("/nonexistent"), pinned, True)
                self.assertEqual((checkout, warning), (None, None), pinned)
                self.assertIn("is not 40 lowercase hex digits", " ".join(problems), pinned)

    def test_counts_are_zero_when_the_checkout_cannot_be_opened(self):
        with tempfile.TemporaryDirectory() as plain:
            problems, _, counts = checker.checkout_problems(
                pathlib.Path(plain), MANIFEST_TEXT, checker.read_vectors(), False
            )
        self.assertEqual(counts, {"fingerprints": 0, "constants": 0, "anchors": 0})
        self.assertEqual(len(problems), 1)
        self.assertIn("cannot read the commit of", problems[0])


class BoundedArithmetic(unittest.TestCase):
    """eval_integer refuses, before computing it, any literal it could not
    stand behind or that could make the check slow."""

    def test_a_subtraction_below_zero_is_refused(self):
        for text in ("0 - 1 + 8", "1 - 2", "2 ^ 3 - 9", "5 - 3 - 3"):
            with self.assertRaisesRegex(ValueError, "below zero", msg=text):
                checker.eval_integer(text)
        self.assertEqual(checker.eval_integer("8 - 1 + 1"), 8)

    def test_a_power_past_the_bound_is_refused_before_it_is_computed(self):
        started = time.monotonic()
        # Refused for the exponent, before the power is computed.
        for text in ("2 ^ 10000000", "10 ^ 129"):
            with self.assertRaisesRegex(ValueError, "past 128", msg=text):
                checker.eval_integer(text)
        # Computed, and refused for reaching 2^128.
        for text in ("2 ^ 128", "3 ^ 81", "2 ^ 64 * 2 ^ 64", "2 ^ 127 + 2 ^ 127"):
            with self.assertRaisesRegex(ValueError, "reaches 2\\^128", msg=text):
                checker.eval_integer(text)
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(checker.eval_integer("2 ^ 127"), 2**127)
        self.assertEqual(checker.eval_integer("1 ^ 10000000"), 1)
        self.assertEqual(checker.eval_integer("0 ^ 10000000"), 0)
        with self.assertRaises(ValueError):
            checker.eval_integer("1" * 40)

    def test_a_chain_of_powers_is_folded_right_to_left_without_recursion(self):
        self.assertEqual(checker.eval_integer("2 ^ 2 ^ 2 ^ 2"), 65536)
        self.assertEqual(checker.eval_integer("2 ^ 3 ^ 2"), 512)
        self.assertEqual(checker.eval_integer("2 * 3 ^ 2"), 18)
        self.assertEqual(checker.eval_integer("2 ^ 3 * 2"), 16)
        with self.assertRaisesRegex(ValueError, "past 128"):
            checker.eval_integer(" ^ ".join(["2"] * 20))
        self.assertEqual(checker.eval_integer(" ^ ".join(["1"] * 32)), 1)

    def test_a_long_or_wide_literal_is_refused(self):
        with self.assertRaisesRegex(ValueError, "longer than 256"):
            checker.eval_integer("1 + " * 64 + "1")
        with self.assertRaisesRegex(ValueError, "more than 64"):
            checker.eval_integer("+".join(["1"] * 33))
        self.assertEqual(checker.eval_integer("+".join(["1"] * 32)), 32)

    def test_a_64_bit_value_stays_below_2_to_the_64(self):
        self.assertEqual(checker.eval_integer("2 ^ 64 - 1", 2**64), 2**64 - 1)
        with self.assertRaisesRegex(ValueError, "not below"):
            checker.eval_integer("2 ^ 64", 2**64)
        self.assertIsNone(checker.constant_problem("def X : Nat := 2 ^ 64\n", "C.lean", "X", None, 2**64))
        self.assertIn("cannot read X", checker.constant_problem("def X : UInt64 := 2 ^ 64\n", "C.lean", "X", None, 2**64))
        source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", "  SAMPLES_PER_SLOT := 2 ^ 64\n")
        self.assertIn("cannot read mainnet's SAMPLES_PER_SLOT", checker.constant_problem(source, "C.lean", "mainnet", "SAMPLES_PER_SLOT", 8))


class ColumnZeroContinuations(unittest.TestCase):
    """Code in column 0 that starts no Lean command is more of the declaration
    above it, so the declaration is refused rather than cut short there."""

    def test_a_continuation_in_column_0_is_refused(self):
        for continuation in ("|> bump", "+ 1", ".field", "termination_by n", "where", "deriving Repr", "#[1, 2]", "@foo"):
            source = CONFIG.replace("  SAMPLES_PER_SLOT := 8\n", f"  SAMPLES_PER_SLOT := 8\n{continuation}\n")
            with self.assertRaisesRegex(LookupError, "starts no Lean command", msg=continuation):
                checker.declaration_text(source, "mainnet")
            problem = checker.constant_problem(source, "C.lean", "mainnet", "SAMPLES_PER_SLOT", 8)
            self.assertIn("cannot read mainnet's SAMPLES_PER_SLOT", problem, continuation)
            self.assertIn("starts no Lean command", problem, continuation)
        # After `minimal`'s closing brace: neither of its fields is read.
        source = CONFIG.replace("MIN_GENESIS_TIME := 1578009600 }", "MIN_GENESIS_TIME := 1578009600 }\n|> bump")
        for field, value in (("SAMPLES_PER_SLOT", 8), ("MIN_GENESIS_TIME", 1578009600)):
            self.assertIn("starts no Lean command", checker.constant_problem(source, "C.lean", "minimal", field, value))

    def test_a_command_in_column_0_ends_the_declaration(self):
        for command in (
            "def g := 2", "theorem t : True := trivial", "example : True := trivial", "@[simp] def g := 2",
            "private def g := 2", "open Foo in", "set_option x true in", "deriving instance Repr for Foo",
            "instance : LT Foo := ⟨fun _ _ => True⟩", "end Config",
        ):
            source = f"def f : Nat :=\n  1\n{command}\n"
            self.assertEqual(checker.declaration_text(source, "f"), "def f : Nat :=\n  1", command)
        # So does a `#` command, though declaration_text refuses a file with one.
        self.assertEqual(checker.text_from("def f : Nat :=\n  1\n#eval 1\n", 0, "f"), "def f : Nat :=\n  1")
        # `deriving` alone is the clause of the inductive above it.
        source = "inductive T where\n  | a\nderiving Repr\ndef g := 1\n"
        with self.assertRaisesRegex(LookupError, "starts no Lean command"):
            checker.declaration_text(source, "T")


class LeanScanner(unittest.TestCase):
    def names(self, source: str) -> list:
        return [(found.name, found.public) for found in checker.lean_declarations(source) if found.name]

    def test_end_closes_one_scope_per_component(self):
        source = """namespace A
namespace B
def inner := 1
end A.B
def two := 2
namespace C.D
def deep := 3
end D
def middle := 4
end C
section S
namespace E
end E
end S
namespace F
section G
end F.G
def rooted := 5
"""
        self.assertEqual(
            [name for name, _ in self.names(source)],
            ["A.B.inner", "two", "C.D.deep", "C.middle", "rooted"],
        )

    def test_a_command_prefixed_with_in_keeps_its_modifiers(self):
        source = """module
@[expose] public section
set_option linter.all true in
private def nextLine := 1
set_option linter.all true in private def sameLine := 1
open Foo in
private theorem opened : True := trivial
attribute [local simp] f in
private def attributed := 1
set_option a true in
open Bar in
@[simp]
private def chained := 1
variable (n : Nat) in
def shown := n
set_option linter.all true in def visible := 1
end
"""
        self.assertEqual(
            self.names(source),
            [
                ("nextLine", False),
                ("sameLine", False),
                ("opened", False),
                ("attributed", False),
                ("chained", False),
                ("shown", True),
                ("visible", True),
            ],
        )
        # The declaration's text starts on its own line, the prefix with it.
        self.assertEqual(
            checker.declaration_text(source, "sameLine"),
            "set_option linter.all true in private def sameLine := 1",
        )

    def test_identifier_characters_are_lean_s(self):
        # Lean 4.36's `isIdFirst` and `isIdRest`: ASCII letters, `_` and the
        # letter-like ranges start an identifier; digits, `'`, `!`, `?` and
        # subscripts only continue one. Other scripts' letters are neither.
        for char in "aZ_αωΓΩϊϻἀ῾ℓℕ℘ℝ⅏𝒜𝖟ÀÖØöøÿĀſ":
            self.assertTrue(checker.is_lean_ident_first(char), repr(char))
            self.assertTrue(checker.is_lean_ident_char(char), repr(char))
        for char in "09'!?₀₉ₐₜᵢᵪⱼ":
            self.assertFalse(checker.is_lean_ident_first(char), repr(char))
            self.assertTrue(checker.is_lean_ident_char(char), repr(char))
        for char in "λΠΣ×÷·¬→жЖ中 .«»-\u00a0":
            self.assertFalse(checker.is_lean_ident_char(char), repr(char))
        # `!` and a digit continue an identifier but start none, so a prefix
        # after them is a word of its own; `℘` starts one, so it is not.
        self.assertFalse(checker.inside_identifier("!", 1))
        self.assertFalse(checker.inside_identifier("12", 2))
        self.assertTrue(checker.inside_identifier("℘", 1))
        self.assertTrue(checker.inside_identifier("x1!", 3))

    def test_interpolated_strings_expose_their_code(self):
        def code(text):
            return checker.code_only(text).split()

        for text in (
            's!"hello {sorry}"',
            'm!"{sorry}"',
            'f!"{sorry}"',
            's! "{sorry}"',
            's!"{{sorry}}"',
            's!"{f "}" ++ sorry}"',
            's!"a {s!"b {sorry}"} c"',
            's!"{x}\n{sorry}"',
            's!"{sorry',
            's!"{ {a := 1}.b sorry }"',
            # Comments between the prefix and its string are whitespace to
            # Lean, so the string is still interpolated.
            's! /- doc -/ "{sorry}"',
            's! -- note\n "{sorry}"',
            's! /- a /- nested -/ b -/"{sorry}"',
            'm! -- one\n  -- two\n  /- three -/\n  "{sorry}"',
            # After a token that cannot start an identifier (`!`, a number),
            # a prefix starts a word of its own.
            '!s!"{sorry}"',
            '1 + 2s!"{sorry}"',
            # `..` and `...` are range tokens, not a field's dot.
            'a..s!"{sorry}"',
            'a...s!"{sorry}"',
        ):
            self.assertIn("sorry", " ".join(code(f"def x := {text}")), text)
        # Lean reads a string after `panic!` or a log function as a plain one,
        # whose `{` opens nothing: the code after it is still code. So does the
        # scan after every interpolating form it does not follow (`dbg_trace`,
        # `trace[a]`, ...: each refuses the file on its own), after a `trace`
        # apart from its `[` (Lean's token is `trace[`), and after a name
        # inside a longer one.
        for call in (
            "panic! ", "logInfo ", "logWarning ", "logError ", "Lean.throwError ", "", "dbg_trace ",
            "throwErrorAt stx ", "trace[a] ", "trace [a] ", "trace /- c -/[a] ", "xtrace[a] ",
            "a.trace[a] ", "℘dbg_trace ",
        ):
            source = f'def x := {call}"{{"\ntheorem t : False := sorry\ndef y := "z"\n'
            self.assertIn("sorry", checker.code_only(source), call)
        for text in (
            '"{sorry}"',
            's!"\\{sorry}"',
            'xs!"{sorry}"',
            'a.s!"{sorry}"',
            # `...` and `.s!`, a name after its dot.
            'a....s!"{sorry}"',
            's!"{x} sorry"',
            's!"{f "sorry"}"',
            's!"é {x} sorry ü"',
            # A `!` inside a comment is no prefix, and a string after an
            # interpolated one is a plain string.
            's /- ! -/ "{sorry}"',
            's!"a" "{sorry}"',
            's! "a" -- c\n "{sorry}"',
            # Only the whole word is a prefix, and only for the string right
            # after it.
            'my_panic! "{sorry}"',
            'a.panic! "{sorry}"',
            # `panic!` takes a term and the log functions a value, so their
            # strings are plain ones (Lean 4.36).
            'panic! "{sorry}"',
            'panic! -- note\n "{sorry}"',
            'logInfo "{sorry}"',
            'logWarning "{sorry}"',
            'logError "{sorry}"',
            # `℘` and `ℓ` are letters to Lean (`isLetterLike`), so these are
            # longer names, not prefixes.
            '℘panic! "{sorry}"',
            '℘dbg_trace "{sorry}"',
            'ℓs!"{sorry}"',
            # A `trace` that is no `trace[` token is a name applied to a list
            # and a plain string.
            'xtrace[a] "{sorry}"',
            'trace [a] "{sorry}"',
            'a.trace[a] "{sorry}"',
            # An escaped identifier's braces are no interpolation's.
            's!"{«{»} sorry"',
        ):
            self.assertNotIn("sorry", " ".join(code(f"def x := {text}")), text)
        source = 'def x := s!"a {b} c"\ndef y := 1'
        self.assertEqual(checker.code_only(source), 'def x := s!   {b}   \ndef y := 1')
        self.assertEqual(checker.code_only(source, keep_literal_delimiters=True), 'def x := s!"  {b}  "\ndef y := 1')
        source = 'def x := s! /- d -/ "a {b} c"\ndef y := 1'
        self.assertEqual(checker.code_only(source), "def x := s!" + " " * 12 + "{b}   \ndef y := 1")
        self.assertEqual(
            checker.code_only(source, keep_literal_delimiters=True), 'def x := s!' + " " * 9 + '"  {b}  "\ndef y := 1'
        )

    def test_an_opener_glued_to_a_token_refuses_the_file(self):
        # Lean reads the longest token first, so a `--` or `/-` right after
        # another character may be the end of a token rather than a comment,
        # and a `'` or `r` the end of one rather than a literal's start. The
        # scan reads such a comment as code, so nothing after it is hidden, and
        # refuses the file either way.
        for source, opener in (
            # These three compile in Lean 4.36, given the instances `f` needs,
            # each with a `sorry`: `<--1` is `<-` and `-1`.
            ("def t : {x : Int //-1 < x} := by sorry", "/-"),
            ("example : False \\/-1 = (-1 : Int) := by sorry", "/-"),
            ("def f : Option Int := do\n  let x : Int <--1\n  sorry", "--"),
            ("def x := y--1 sorry", "--"),
            ("def x := (/- c -/ sorry)", "/-"),
        ):
            line = 1 + source.count("\n", 0, source.index(opener))
            self.assertEqual(checker.unsupported_syntax(source), [(line, opener)], source)
            self.assertIn("sorry", checker.code_only(source), source)
        # `]'` is one token (`xs[i]'h`), so this is a string and a `sorry` to
        # Lean, and a character literal and a string to the scan.
        source = "def x : Nat := #[5][0]'\"' + \" + sorry + \"\".length"
        self.assertEqual(checker.unsupported_syntax(source), [(1, "'")])
        self.assertEqual(checker.unsupported_syntax('def x := a ~r"\\" sorry "'), [(1, 'r"')])
        self.assert_refused(
            CONFIG.replace("end Config", "def x := y/- c -/\nend Config"),
            "line 15: `/-` glued to the token before it, which Lean may read as part of that token, "
            "is not supported by the source-level scanner",
        )
        # After whitespace, a comment, a literal or an interpolation's brace,
        # and at the start of the source, one is what it looks like.
        for source in (
            "-- sorry",
            "/- sorry -/-- sorry",
            'def x := "a"-- sorry',
            "def x := 'a'/- sorry -/'b'",
            'def x := s!"{/- sorry -/ y}"/- sorry -/',
            'def x := r"a"r"sorry"',
            "def x := xs[i]'h",
            "def x := y - -1 / -1",
        ):
            self.assertEqual(checker.unsupported_syntax(source), [], source)
            for keep in (False, True):
                self.assertNotIn("sorry", checker.code_only(source, keep), source)

    def test_words_the_kernel_check_rests_on_stay_code_after_an_operator(self):
        # `check-ethlib` looks for these words in the same text: an operator
        # ending in a `/` or `-` before a `-` must not blank them.
        for operator in ("//-1", "\\/-1", "<--1"):
            for text in ("by sorry", "by native_decide", "set_option debug.skipKernelTC true", "by stop trivial"):
                source = f"def x := a {operator} {text}\n"
                self.assertEqual(checker.code_only(source), source)
                self.assertEqual(len(checker.unsupported_syntax(source)), 1, source)

    def test_comments_and_literals_end_where_lean_ends_them(self):
        # Lean takes the character after a `/-` with it, so `/-/-/` is a whole
        # comment and `/--/` an open one; its character literals hold any
        # character but `'` and `\\`, or one of its escapes; and no identifier
        # reaches back into a literal.
        for source in (
            "theorem t : 1 = 2 := /-/-/ sorry",
            "def x := /- a /- b -/ c -/ sorry",
            "def x := /---/ sorry",
            "def x := f '\n'\"\" sorry",
            "def x := f 'a''\"' sorry \"\"",
            "def x := f '\\u0022' sorry",
            "def x := f 'a's!\"{sorry}\"",
            'def x := f "a"s!"{sorry}"',
        ):
            self.assertEqual(checker.unsupported_syntax(source), [], source)
            for keep in (False, True):
                self.assertIn("sorry", checker.code_only(source, keep), source)
        for source in (
            "/--/ sorry -/ def x := 1",
            "/-!/ sorry -/ def x := 1",
            '/-- - -- " -/ def x := 1',
            "/-",
            "def x := 1 /-/",
        ):
            self.assertEqual(checker.unsupported_syntax(source), [], source)
            self.assertNotIn("sorry", checker.code_only(source), source)
            self.assertEqual(len(checker.code_only(source)), len(source), source)

    def test_a_doc_comment_starting_with_a_comment_refuses_the_file(self):
        # Lean 4.35 compiles the first three with the `sorry` in them, and 4.36
        # reads each of those as one comment to its end: 4.35 skips the `-- /-`
        # after a doc comment's opener as a comment of its own. The two agree
        # on every other doc comment, `/---` (the opener and a `-`) among them,
        # and on a plain comment, whose `/-` is no token.
        refused = [(1, checker.COMMENT_IN_DOC_COMMENT)]
        for source in (
            "/-- -- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/-! -- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/--\n-- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/--\r\n \t-- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/---- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/-- /- -/ -/\ntheorem t : 1 = 2 := sorry",
            "/-! /- -/ -/\ntheorem t : 1 = 2 := sorry",
            "/--/- -/ -/\ntheorem t : 1 = 2 := sorry",
            '/-- -- " -/ def x := 1',
            "/--\u00a0-- -/ def x := 1",
            "/-- --",
        ):
            self.assertEqual(checker.unsupported_syntax(source), refused, source)
        # On the line of its opener, inside an interpolation too, and once
        # however many comments it nests.
        self.assertEqual(
            checker.unsupported_syntax('def x := s!"{\n/--\n/- /-- -- -/ -/ -/ y}"'),
            [(2, checker.COMMENT_IN_DOC_COMMENT)],
        )
        self.assert_refused(
            CONFIG.replace("end Config", "/-! -- a -/\nend Config"),
            "line 15: a doc comment that starts with a comment marker (`/-- --`), which may end elsewhere "
            "in Lean 4.35 than in 4.36, is not supported by the source-level scanner",
        )
        for source in (
            "/-- doc -/",
            "/-! module doc -/",
            "/--doc -- /- nested -/ -/",
            "/-!\n# Title\n-- a line\n-/",
            "/-- - -- a list -/",
            "/-- -/",
            "/---/",
            "/--- doc -/",
            "/--",
            "/- -- plain -/",
            "/- /- plain -/ -/",
            "/- /-- -- nested -/ -/",
            "-- /-- -- text",
        ):
            self.assertEqual(checker.unsupported_syntax(source + "\n"), [], source)
            self.assertEqual(checker.code_only(source + "\n").strip(), "", source)
        self.assertEqual(checker.unsupported_syntax('def x := "/-- -- "'), [])

    def test_an_exit_command_refuses_the_file(self):
        # Lean 4.36 reads nothing after an `#exit`, and exits 0: a declaration
        # there is none, whatever its text. The token ends where it does
        # whatever is glued to it.
        for source in (
            "#exit",
            "theorem a : 1 = 1 := rfl\n#exit\ntheorem t : 1 = 2 := garbage",
            "theorem a : 1 = 1 := (rfl)#exit theorem t : 1 = 2 := garbage",
            "theorem a : 1 = 1 := rfl\n  #exitfoo",
        ):
            line = 1 + source.count("\n", 0, source.index("#exit"))
            self.assertEqual(checker.unsupported_syntax(source), [(line, checker.EXIT_COMMAND)], source)
        self.assert_refused(
            CONFIG.replace("end Config", "#exit\nend Config"),
            "line 15: `#exit`, after which Lean reads nothing more of the file, is not supported by "
            "the source-level scanner",
        )
        for source in ("-- #exit", "/-- see eip-8282#exit-requests -/", 'def x := "#exit"', "def x := exit"):
            self.assertEqual(checker.unsupported_syntax(source), [], source)

    def test_a_name_right_after_a_hash_refuses_the_file(self):
        # Lean ends a `#` command's token where it does whatever is glued to
        # it: Lean 4.36 compiles each of the first four, axiom and all, and no
        # word of theirs is `axiom` to the scan.
        for source in (
            "#eval1.e5axiom bad : 1 = 2",
            "#eval1axiom bad : 1 = 2",
            "#whereaxiom bad : 1 = 2",
            "#versionaxiom bad : 1 = 2",
            # A `grind` anchor and a term.
            "#ab12sorry",
            # No vector literal without its `[`.
            "#vsorry",
            "#v1",
            "#v [1, 2]",
            'def x := s!"{#ab12sorry}"',
            "#ℕ",
            "#_x",
            # One token and a term or a name, refused all the same.
            "#eval 1",
            "#check x",
            "#print axioms x",
            "#guard_msgs in",
            "def x := 0#w",
        ):
            self.assertEqual(checker.unsupported_syntax(source), [(1, checker.NAME_AFTER_HASH)], source)
            self.assertEqual(checker.forbidden_tokens(source), [], source)
        # A digit after the `#` starts a number, and a name glued to that one.
        for source in ("#0ab1sorry", "def x := 0#256sorry"):
            self.assertEqual(checker.unsupported_syntax(source), [(1, checker.GLUED_NUMBER)], source)
        self.assert_refused(
            CONFIG.replace("end Config", "#eval1axiom bad : 1 = 2\nend Config"),
            "line 15: a name right after a `#` (`#name`), which Lean may read as more than one token, "
            "is not supported by the source-level scanner",
        )
        for source in (
            "def x := #[1, 2]",
            "def x := #[a, b]",
            "def x := #v[1, 2]",
            "def x := #v[a, b]",
            "def x := 0#256",
            "def x := 0#32",
            "def x := 0#(w)",
            "-- #eval",
            "/- #eval -/",
            'def x := "#eval"',
            'def x := r#"#eval"#',
            'def x := s!"#eval{y}"',
        ):
            self.assertEqual(checker.unsupported_syntax(source), [], source)
            self.assertEqual(checker.forbidden_tokens(source), [], source)
        # What a literal's brackets hold is read.
        for source in ("def x := #[sorry]", "def x := #v[sorry]"):
            self.assertEqual(checker.forbidden_tokens(source), [(1, "sorry")], source)

    def test_an_interpolating_form_after_a_number_s_point_refuses_the_file(self):
        # Lean takes a decimal number's point with it and refuses a name right
        # after the two, so an interpolating form there is no field, whose
        # string would be a plain one.
        for text in (
            '1.s!"{sorry}"',
            '1.m!"{sorry}"',
            '1.f!"{sorry}"',
            '1.dbg_trace "{sorry}"',
            '1.println! "{sorry}"',
            '1.trace[a] "{sorry}"',
            '1.s! "{x}"',
            '1_0.s!"{sorry}"',
            '!1.s!"{sorry}"',
            'f 1.5.s!"{sorry}"',
            's!"{1.s!"{sorry}"}"',
            # A field after a `0x` number or a field's index in Lean, refused
            # all the same.
            '0x1.s!"{sorry}"',
            'a.1.s!"{sorry}"',
        ):
            found = checker.unsupported_syntax(f"def x := {text}")
            self.assertEqual(found, [(1, checker.INTERPOLATING_AFTER_NUMBER)], text)
        self.assert_refused(
            CONFIG.replace("end Config", 'def x := 1.s!"a"\nend Config'),
            "line 15: an interpolating form right after a number's point (`1.s!`) is not supported by "
            "the source-level scanner",
        )
        # A field of a name that ends in a digit or a subscript, a longer
        # name, a range, and a prefix apart from the number.
        for text in (
            'x1.s!"{y}"',
            'h₁.dbg_trace "{y}"',
            "a.1.s!x",
            "a.1.length",
            '1..s!"{y}"',
            '1. s!"{y}"',
            "1.5 + y",
        ):
            self.assertEqual(checker.unsupported_syntax(f"def x := {text}"), [], text)
        # Apart from the number, the string is interpolated, as in Lean.
        self.assertIn("sorry", checker.code_only('def x := f 1. s!"{sorry}"'))

    def test_a_step_the_kernel_does_not_check_refuses_the_file(self):
        # The script reads files the manifest does not name, which
        # `check-ethlib` does not look in.
        for text, word in (
            ("theorem t : p := by sorry", "sorry"),
            ("axiom t : p", "axiom"),
            ("theorem t : p := by native_decide", "native_decide"),
            ("theorem t : p := by bv_decide?", "bv_decide?"),
            ("theorem t : p := Lean.ofReduceBool b true rfl", "ofReduceBool"),
            ("theorem t : p := (ofReduceBool b true rfl)", "ofReduceBool"),
            ("theorem t : p := Lean.ofReduceNat m n rfl", "ofReduceNat"),
            ("def t : True := Lean.trustCompiler", "trustCompiler"),
            ("def t : Bool := !sorry", "sorry"),
            ('def t := s!"{sorry}"', "sorry"),
        ):
            self.assertEqual(checker.forbidden_tokens(f"\n{text}\n"), [(2, word)], text)
            self.assert_refused(
                CONFIG.replace("end Config", f"{text}\nend Config"),
                f"line 15: `{word}` (a file read here must hold no unproved step, assumed axiom or "
                "skipped kernel check)",
            )
        for word in checker.FORBIDDEN_TOKENS:
            self.assertEqual(checker.forbidden_tokens(f"def x := a.{word}\n"), [(1, word)], word)
        for text in (
            "def x := 1 -- Lean.trustCompiler",
            'def x := "sorry"',
            "def ofReduceBoolean := trustCompilers",
            "def sorry_free := ℘sorry",
            "theorem t : p := by decide +kernel",
        ):
            self.assertEqual(checker.forbidden_tokens(text), [], text)
            source = CONFIG.replace("end Config", f"{text}\nend Config")
            self.assertEqual(checker.config_value(source, "minimal", "SAMPLES_PER_SLOT"), 8, text)

    def test_a_name_glued_to_a_number_refuses_the_file(self):
        # Lean ends a number at its last digit and reads what follows as
        # another token: `iterate 0x1sorry` compiles in Lean 4.36, `sorry` and
        # all.
        for source in (
            "theorem t : 1 = 2 := by iterate 0x1sorry",
            "theorem t : 1 = 2 := by iterate 1_0sorry",
            'def x := f 0xFs!"{sorry}"',
            "def x := f 0xF'\"' sorry \"\"",
            "def x := 1e5",
            "def x := 0b1",
            "def x := 1.5axiom",
            "def x := 1.0e5axiom",
            "def x := 1.e+5axiom",
            "def x := 1.e-5axiom",
        ):
            self.assertEqual(checker.unsupported_syntax(source), [(1, checker.GLUED_NUMBER)], source)
        for source in ("def x1 := 0x1F + 1_000 + a.1.2 + 2.5", "def h₁' := x₁", "def y0sorry := 1"):
            self.assertEqual(checker.unsupported_syntax(source), [], source)
        self.assert_refused(
            CONFIG.replace("end Config", "def x := 1e5\nend Config"),
            "line 15: a name glued to a number (`0x1name`), which Lean reads as two tokens, is not "
            "supported by the source-level scanner",
        )

    def test_an_exponent_after_a_number_s_point_refuses_the_file(self):
        # Lean takes an exponent right after a decimal number's point with the
        # number and reads what follows its digits as another token: Lean 4.36
        # compiles `def x : Float := 1.e5axiom bad : 1 = 2`, axiom and all.
        for text in (
            "1.e5axiom bad : 1 = 2",
            "1.E5axiom bad : 1 = 2",
            "0.e5axiom bad : 1 = 2",
            "1.e5_0sorry",
            "1_0.e5sorry",
            "!1.e5sorry",
            '1.e5s!"{sorry}"',
            "1.e5'\"' sorry \"\"",
            's!"{1.e5sorry}"',
            "1.e5",
            # A field after a `0x` number, a field's index or a number with
            # decimals in Lean, refused all the same.
            "0x1.e5",
            "a.1.e5",
            "1.5.e5",
        ):
            found = checker.unsupported_syntax(f"def x := {text}")
            self.assertEqual(found, [(1, checker.GLUED_NUMBER)], text)
        self.assert_refused(
            CONFIG.replace("end Config", "def x := 1.e5axiom bad : 1 = 2\nend Config"),
            "line 15: a name glued to a number (`0x1name`), which Lean reads as two tokens, is not "
            "supported by the source-level scanner",
        )
        # A field of a name, one that ends in a digit or a subscript included,
        # a number with decimals, a range, and a name apart from the number.
        for text in ("x1.e5", "h₁.e5", "a.e5", "a.E5sorry", "1.5", "1..e5", "1. e5", "a.1.e", "e5"):
            self.assertEqual(checker.unsupported_syntax(f"def x := {text}"), [], text)
            self.assertEqual(checker.forbidden_tokens(f"def x := {text}"), [], text)

    def test_a_name_literal_is_no_interpolating_prefix(self):
        # A backquote before `s!`, `m!` or `f!` makes a name literal (`` `s! ``
        # is the `Lean.Name` `s!`), not a prefix, so Lean 4.36 reads the string
        # after it as a plain one: its `{` opens no interpolation, and the code
        # after it is still code. ``` ``s! ``` (which Lean refuses, expecting
        # an identifier after the two backquotes) is no prefix either.
        for quote in ("`", "``"):
            for prefix in checker.INTERPOLATING_PREFIXES:
                source = (
                    "import Lean\n"
                    "def useName (_ : Lean.Name) (_ : String) := 0\n"
                    f'def value := useName {quote}{prefix} "{{"\n'
                    "def «example» : Nat := sorry\n"
                )
                line = checker.code_only(source).split("\n")[3]
                self.assertIn("sorry", line, source)
                self.assertIn("«example»", line, source)
                self.assertEqual(checker.unsupported_syntax(source), [(4, checker.ESCAPED_IDENTIFIER)], source)
                with self.assertRaisesRegex(LookupError, re.escape("line 4: escaped identifier"), msg=source):
                    checker.declaration_text(source, "value")
                text = f'def x := useName {quote}{prefix} "{{sorry}}"\n'
                self.assertNotIn("sorry", checker.code_only(text), text)
        # A quoted `sorry` or `dbg_trace` is still found and refused: a name
        # literal hides no code, so reading one as a word is the safe side.
        self.assertIn("sorry", checker.code_only("def x := `sorry\n"))
        self.assertEqual(checker.unsupported_syntax('def x := `dbg_trace "{x}"\n'), [(1, "dbg_trace")])

    def assert_refused(self, source: str, message: str):
        """Every reader of a declaration refuses `source` with `message`
        (a LookupError, which every_fingerprint and constant_problem report),
        before any declaration is looked for: `mainnet` itself is readable."""
        for name, read in (
            ("declaration_text", lambda: checker.declaration_text(source, "mainnet")),
            ("fingerprint", lambda: checker.fingerprint(source, "mainnet")),
            ("instance_fingerprint", lambda: checker.instance_fingerprint(source, "instance : LT Fork")),
            ("config_value", lambda: checker.config_value(source, "mainnet", "SAMPLES_PER_SLOT")),
            ("declaration_value", lambda: checker.declaration_value(source, "mainnet")),
        ):
            with self.assertRaises(LookupError, msg=name) as raised:
                read()
            self.assertIn(message, str(raised.exception), name)

    def test_unsupported_interpolating_forms_refuse_the_file(self):
        # Every interpolating form but `s!`, `m!` and `f!` refuses the file, as
        # a whole identifier anywhere in its code, an interpolation included,
        # with or without a `sorry` after it: the scan reads its string as a
        # plain one, so a `"{"` there would hide the code Lean reads after it.
        self.assertEqual(checker.config_value(CONFIG, "mainnet", "SAMPLES_PER_SLOT"), 8)
        for text, what in (
            ('throwErrorAt s! /- ok -/ "here" "{(sorry : Nat)}"', "throwErrorAt"),
            ('throwErrorAt (do throwErrorAt stx "{(sorry : Nat)}") "..."', "throwErrorAt"),
            ('throwErrorAt (Syntax.mkStrLit s!"here") "{(sorry : Nat)}"', "throwErrorAt"),
            ('trace[Meta.debug] "{(sorry : Nat)}"', "trace["),
            ('dbg_trace "value {(sorry : Nat)}"; 0', "dbg_trace"),
            ('println! "{(sorry : Nat)}"', "println!"),
            ('Macro.trace[a] "{sorry}"', "Macro.trace["),
            ('trace_goal[a] "{sorry}"', "trace_goal["),
            ('reportIssue! "{sorry}"', "reportIssue!"),
            # Inside an interpolation, and after a token that starts no
            # identifier.
            ('s!"{dbg_trace "a"; 1}"', "dbg_trace"),
            ('!dbg_trace "{x}"', "dbg_trace"),
            ('f (println! "{x}")', "println!"),
        ):
            found = checker.unsupported_syntax(f"def x := {text}\ndef y := 1\n")
            self.assertIn((1, what), found, text)
            self.assertEqual(set(found), {(1, what)}, text)
            source = CONFIG.replace("end Config", f"def helper := {text}\nend Config")
            self.assert_refused(source, f"line 15: `{what}` takes an interpolated string, which the source-level scanner does not follow")
            self.assertIn("cannot read mainnet's SAMPLES_PER_SLOT: line 15: `", self.problem(source))
        for word in checker.UNSUPPORTED_WORDS:
            self.assertEqual(checker.unsupported_syntax(f'def x := {word} "{{x}}"\n'), [(1, word)], word)
        for token in checker.UNSUPPORTED_BRACKETED:
            self.assertEqual(checker.unsupported_syntax(f'def x := {token}a] "{{x}}"\n'), [(1, token)], token)
        # Refused when its message hides the `sorry` from the scan.
        self.assertNotIn("sorry", checker.code_only('def x := throwErrorAt s! /- ok -/ "here" "{(sorry : Nat)}"\n'))
        # Not one of them: a longer name, a field or qualified name, a `trace`
        # apart from its `[`, a word in a comment or a literal. The file is
        # read as before.
        for text in (
            'xdbg_trace "{sorry}"',
            'a.dbg_trace "{sorry}"',
            '℘dbg_trace "{sorry}"',
            "dbg_trace' \"{sorry}\"",
            'xtrace[a] "{sorry}"',
            'a.trace[a] "{sorry}"',
            '℘trace[a] "{sorry}"',
            'Lean.Macro.trace[a] "{sorry}"',
            'trace [a] "{"',
            'trace /- c -/[a] "{"',
            "trace",
            'Lean.throwError "{sorry}"',
            'x.println! "{sorry}"',
            'throwErrorAtX stx "{sorry}"',
            'panic! "{"',
            'logInfo "{"',
            '1 -- dbg_trace "{"',
            '"throwError trace[a] v!"',
            "/- println! -/ 1",
        ):
            self.assertEqual(checker.unsupported_syntax(f"def x := {text}\ndef y := 1\n"), [], text)
            source = CONFIG.replace("end Config", f"def helper := {text}\nend Config")
            self.assertEqual(checker.config_value(source, "minimal", "SAMPLES_PER_SLOT"), 8, text)
        # A plain string's `{` opens nothing, so the `sorry` after it is
        # still code.
        for call in ("trace [a] ", "panic! ", "xtrace[a] ", "℘dbg_trace "):
            source = f'def x := {call}"{{"\n  sorry\n'
            self.assertEqual(checker.unsupported_syntax(source), [], call)
            self.assertIn("sorry", checker.code_only(source).split("\n")[1], call)

    def problem(self, source: str):
        return checker.constant_problem(source, "EthLib/Consensus/Config.lean", "mainnet", "SAMPLES_PER_SLOT", 8)

    def test_an_escaped_identifier_refuses_the_file(self):
        # An escaped identifier refuses the file, wherever it stands in code
        # and whatever it holds: a bracket in one (`«(»`) is no bracket to
        # Lean, nor a `sorry` in one a `sorry`. code_only still keeps it as one
        # token through its first `»`, as Lean reads it, so a `--`, `/-`, `"`,
        # `'` or `r"` inside opens no comment or literal and the code after it
        # is still read. Unclosed, the rest is code.
        for name in ("«has--dash»", '«a"b»', "«/-»", "«'»", '«r"»', "«a b»", "«}»"):
            source = f"def {name} : Nat := sorry\ndef y := 1\n"
            code = checker.code_only(source)
            self.assertIn("sorry", code, name)
            self.assertIn(name, code, name)
            self.assertEqual(checker.unsupported_syntax(source), [(1, checker.ESCAPED_IDENTIFIER)], name)
        message = "escaped identifier `«...»` is not supported by the source-level scanner"
        record = '{ mainnet with\n    CONFIG_NAME := "minimal"\n    MIN_GENESIS_TIME := 1578009600 }'
        source = CONFIG.replace(record, "{ mainnet with Y := «(», X := 9, Z := «)» }")
        for declaration, field in (("minimal", "X"), ("minimal", "Y"), ("minimal", "SAMPLES_PER_SLOT"), ("mainnet", "SAMPLES_PER_SLOT")):
            with self.assertRaises(LookupError, msg=(declaration, field)) as raised:
                checker.config_value(source, declaration, field)
            self.assertEqual(str(raised.exception), f"line 12: {message}")
        for declaration in ("def «has--dash» : Nat := sorry", "def «has sorry» : Nat := 1", "def x := y»"):
            self.assert_refused(CONFIG.replace("end Config", f"{declaration}\nend Config"), f"line 15: {message}")
        # outer_level refuses one on its own too, before reading a bracket in it.
        with self.assertRaisesRegex(ValueError, re.escape(message)):
            checker.outer_level(" mainnet with Y := «(», X := 9, Z := «)» ")
        self.assertIn("sorry", checker.code_only("def «oops : Nat := 1 -- sorry\n"))
        self.assertIn("sorry", checker.code_only('def x := s!"{«}»} {sorry}"'))
        # Outside code, a `«` is text: in a comment or a literal it opens
        # nothing and refuses nothing.
        source = "-- «\ndef x := \"«\" -- sorry\n/- « -/\ndef c := '«'\ndef r := r\"»\"\n"
        self.assertNotIn("sorry", checker.code_only(source))
        self.assertEqual(checker.unsupported_syntax(source), [])
        source = CONFIG.replace("end Config", "-- «(»\ndef c := '«'\nend Config")
        self.assertEqual(checker.config_value(source, "minimal", "SAMPLES_PER_SLOT"), 8)


FORK_LEAN = """module
@[expose] public section
namespace EthLib.Base
inductive Fork where
  | phase0
  | altair
  | bellatrix
  deriving DecidableEq, Ord, Repr
namespace Fork
instance : LT Fork := ⟨fun a b => a.ctorIdx < b.ctorIdx⟩
instance : LE Fork := ⟨fun a b => a.ctorIdx ≤ b.ctorIdx⟩
instance (a b : Fork) : Decidable (a < b) := Nat.decLt _ _
end Fork
end EthLib.Base
"""


class ForkOrder(unittest.TestCase):
    """`Fork`'s constructors and its `LT` and `LE` instances are fingerprinted,
    so a reordered constructor or a changed ordering fails."""

    def setUp(self):
        self.repo = ScratchRepo(self)
        self.repo.write("EthLib/Base/Fork.lean", FORK_LEAN)
        pinned = self.repo.commit("pin")
        self.checkout = checker.Checkout(self.repo.root, pinned)
        ported = {"EthLib/Base/Fork.lean#Fork": checker.fingerprint(FORK_LEAN, "Fork")}
        instances = {
            f"EthLib/Base/Fork.lean#instance : {order} Fork": checker.instance_fingerprint(
                FORK_LEAN, f"instance : {order} Fork"
            )
            for order in ("LT", "LE")
        }
        for patched in (
            mock.patch.dict(checker.PORTED, ported, clear=True),
            mock.patch.dict(checker.PORTED_INSTANCES, instances, clear=True),
        ):
            patched.start()
            self.addCleanup(patched.stop)

    def problems_with(self, source: str) -> list:
        self.repo.write("EthLib/Base/Fork.lean", source)
        checkout = checker.Checkout(self.repo.root, self.repo.commit("change"))
        problems, matched = checker.fingerprint_problems(checkout)
        self.assertEqual(matched + len(problems), 3)
        return problems

    def test_the_pinned_text_matches(self):
        self.assertEqual(checker.fingerprint_problems(self.checkout), ([], 3))

    def test_reordered_constructors_fail(self):
        problems = self.problems_with(FORK_LEAN.replace("  | altair\n  | bellatrix\n", "  | bellatrix\n  | altair\n"))
        self.assertEqual(len(problems), 1)
        self.assertIn("EthLib/Base/Fork.lean#Fork changed", problems[0])

    def test_a_changed_ordering_instance_fails(self):
        problems = self.problems_with(FORK_LEAN.replace("a.ctorIdx ≤ b.ctorIdx", "b.ctorIdx ≤ a.ctorIdx"))
        self.assertEqual(len(problems), 1)
        self.assertIn("EthLib/Base/Fork.lean#instance : LE Fork changed", problems[0])
        problems = self.problems_with(FORK_LEAN.replace("a.ctorIdx < b.ctorIdx", "a.ctorIdx > b.ctorIdx"))
        self.assertEqual(len(problems), 1)
        self.assertIn("instance : LT Fork changed", problems[0])

    def test_a_header_names_an_instance_by_whole_words(self):
        # `instance : LE ForkSet` is not `instance : LE Fork`.
        widened = FORK_LEAN.replace("end Fork", "instance : LE ForkSet := ⟨fun _ _ => True⟩\nend Fork")
        self.assertEqual(self.problems_with(widened), [])

    def test_a_second_instance_of_the_header_fails(self):
        doubled = FORK_LEAN.replace("end Fork", "instance : LE Fork := ⟨fun _ _ => True⟩\nend Fork")
        problems = self.problems_with(doubled)
        self.assertEqual(len(problems), 1)
        self.assertIn("names 2 instances", problems[0])


def row(component: str, case: str) -> dict:
    return dict(rows(component)[case])


class VectorSchema(unittest.TestCase):
    """Every row is held to its component's fields and their values before it
    is evaluated, and the file to the coverage it has to keep."""

    def problems(self, component: str, fields: dict) -> str:
        return " ".join(checker.check_vector(component, fields))

    def test_an_unknown_field_or_component_is_refused(self):
        gindex = {"name": "EXECUTION_PAYLOAD_GINDEX", "value": "25"}
        self.assertEqual(self.problems("gindex_constant", gindex), "")
        self.assertIn(
            "`divergence` is no field the file defines for `gindex_constant`",
            self.problems("gindex_constant", {**gindex, "divergence": "typo"}),
        )
        self.assertIn("unknown component `gindex_constants`", self.problems("gindex_constants", gindex))
        self.assertIn("no `value`", self.problems("gindex_constant", {"name": "EXECUTION_PAYLOAD_GINDEX"}))

    def test_a_repeated_field_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "vectors.txt"
            path.write_text("gindex_constant name=EXECUTION_PAYLOAD_GINDEX value=25 value=26\n")
            with mock.patch.object(checker, "VECTORS", path), self.assertRaisesRegex(SystemExit, "repeated field `value=26`"):
                checker.read_vectors()

    def test_each_value_is_checked_against_its_field(self):
        minimal = next(fields for _, kind, fields in checker.read_vectors() if kind == "update_ranking" and fields["preset"] == "minimal")
        self.assertEqual(self.problems("update_ranking", minimal), "")
        seats = {**minimal, "new": "33/true/true/10/5/11", "old": "32/true/true/10/5/11", "better": "true"}
        self.assertIn("33 participants, more than a minimal sync committee's 32 seats", self.problems("update_ranking", seats))
        mainnet = {**seats, "preset": "mainnet"}
        self.assertEqual(self.problems("update_ranking", mainnet), "")
        self.assertIn("513 participants", self.problems("update_ranking", {**mainnet, "new": "513/true/true/10/5/11"}))
        groups = row("custody_groups", "consensus-specs/get_custody_groups_2")
        for key, value, needle in (
            ("node_id", groups["node_id"][:-2], "is not 32 bytes"),
            ("node_id", groups["node_id"][2:] + "00", "is not 32 bytes"),
            ("count", "+6", "not a u64"),
            ("count", "06", "not a u64"),
            ("count", "1_0", "not a u64"),
            ("count", "18446744073709551616", "not a u64"),
            ("groups", "27,,29", "not a u64"),
            ("error", "out_of_fuel", "none of"),
        ):
            self.assertIn(needle, self.problems("custody_groups", {**groups, key: value}), (key, value))
        self.assertIn("not exactly one whole answer", self.problems("custody_groups", {**groups, "error": "too_many_groups"}))
        self.assertIn("not exactly one whole answer", self.problems("custody_groups", {k: v for k, v in groups.items() if k != "groups"}))
        sampling = next(fields for _, kind, fields in checker.read_vectors() if kind == "sampling" and "error" in fields)
        self.assertEqual(self.problems("sampling", sampling), "")
        self.assertIn("not exactly one whole answer", self.problems("sampling", {**sampling, "size": "8"}))
        enr = row("enr_fork_id", "genesis")
        self.assertIn("is not 7 epochs", self.problems("enr_fork_id", {**enr, "forks": "1,2,3,4,5,10"}))
        self.assertIn("`nfd`: `x` is not a u64", self.problems("enr_fork_id", {**enr, "nfd": "at:x"}))
        self.assertIn("none of none, zero or at:<epoch>", self.problems("enr_fork_id", {**enr, "nfd": "12"}))
        disconnect = row("may_disconnect", "same_entries")
        self.assertIn("is not 4 bytes", self.problems("may_disconnect", {**disconnect, "local": "0x010203/0x09000001/500"}))

    def test_the_file_keeps_its_coverage(self):
        vectors = checker.read_vectors()
        self.assertEqual(checker.coverage_problems(vectors), [])

        def without(predicate):
            return [vector for vector in vectors if not predicate(vector[1], vector[2])]

        cases = {
            "gloas state gindices": without(lambda kind, fields: kind == "state_gindices" and fields["fork"] == "gloas"),
            "a gindex constant": without(
                lambda kind, fields: kind == "gindex_constant" and fields["name"] == "EXECUTION_BLOCK_HASH_GINDEX_GLOAS"
            ),
            "minimal rankings": without(lambda kind, fields: kind == "update_ranking" and fields["preset"] == "minimal"),
            "every may_disconnect": without(lambda kind, _: kind == "may_disconnect"),
        }
        for what, changed in cases.items():
            self.assertNotEqual(checker.coverage_problems(changed), [], what)
            # And the run reports it, with every row of its own still fine.
            self.assertIn(checker.coverage_problems(changed)[0], " ".join(checker.vector_problems(changed)), what)
        self.assertEqual(checker.vector_problems(vectors), [])
        gloas = next(vector for vector in vectors if vector[1] == "state_gindices" and vector[2]["fork"] == "gloas")
        self.assertIn("not each of", " ".join(checker.coverage_problems(vectors + [gloas])))
        anchor = next(vector for vector in vectors if vector[2].get("case", "").startswith("consensus-specs/"))
        self.assertIn("is pinned 2 times", " ".join(checker.coverage_problems(vectors + [anchor])))
        self.assertIn("no `state_gindices` vector", " ".join(checker.coverage_problems(without(lambda kind, _: kind == "state_gindices"))))

    def test_no_fork_ahead_needs_one_digest_and_a_difference(self):
        no_fork = row("may_disconnect", "neither_side_has_a_fork_ahead_at_the_last_epoch")
        self.assertEqual(checker.refinement_problems(no_fork), [])
        other_digest = {**no_fork, "remote": no_fork["remote"].replace("0x01020304", "0x05060708", 1)}
        self.assertIn("does not fit the row's inputs", " ".join(checker.refinement_problems(other_digest)))
        same_entries = {**no_fork, "remote_nfd": no_fork["local_nfd"]}
        self.assertIn("does not fit the row's inputs", " ".join(checker.refinement_problems(same_entries)))


class AnchorMeta(unittest.TestCase):
    KEYS = {"custody_group", "result"}

    def test_a_case_is_read_strictly(self):
        self.assertEqual(checker.read_meta("custody_group: 55\nresult: [55]\n", self.KEYS), {"custody_group": "55", "result": "[55]"})
        folded = "node_id: \n  123\ncustody_group_count: 2\nresult: [1, \n    2]\n"
        meta = checker.read_meta(folded, {"node_id", "custody_group_count", "result"})
        self.assertEqual((meta["node_id"], meta["result"]), ("123", "[1, 2]"))
        for text, needle in (
            ("custody_group: 55\ncustody_group: 56\nresult: [55]\n", "given twice"),
            ("custody_group: 55\nresult [55]\n", "not `key: value`"),
            ("custody_group: 55\nresult: [55]\nnote: x\n", "holds"),
            ("result: [55]\n", "holds"),
            ("custody_group: 55\n\nresult: [55]\n", "blank"),
            ("  55\ncustody_group: 55\nresult: [55]\n", "continues no key"),
        ):
            with self.assertRaisesRegex(ValueError, needle, msg=text):
                checker.read_meta(text, self.KEYS)

    def test_a_key_is_a_block_mapping_key(self):
        # YAML reads `key:value`, with no blank after the colon, as one plain
        # scalar rather than as a key and its value.
        for text in ("custody_group:55\nresult:[55]\n", "custody_group: 55\nresult:[55]\n", "custody_group:55\nresult: [55]\n"):
            with self.assertRaisesRegex(ValueError, "not `key: value`", msg=text):
                checker.read_meta(text, self.KEYS)
        # A tab after the colon is a blank, and so is the end of the line.
        self.assertEqual(checker.read_meta("custody_group:\t55\nresult:\n  [55]\n", self.KEYS), {"custody_group": "55", "result": "[55]"})
        # A continuation is indented with spaces only: YAML refuses a tab there.
        for text in ("custody_group:\n\t55\nresult: [55]\n", "custody_group:\n \t55\nresult: [55]\n"):
            with self.assertRaisesRegex(ValueError, "indented with a tab", msg=text):
                checker.read_meta(text, self.KEYS)
        for text in ("custody_group: 55\n\t\nresult: [55]\n", "custody_group: 55\n  \nresult: [55]\n"):
            with self.assertRaisesRegex(ValueError, "blank", msg=text):
                checker.read_meta(text, self.KEYS)

    def test_only_yaml_line_breaks_end_a_line(self):
        # Python's str.splitlines also breaks at `\v`, `\f`, `\x1c` to `\x1e`,
        # `\x85`, ` ` and ` `, which YAML 1.2 reads as no line
        # break: `result:\v  [1, 2]` would read as a key and a continuation.
        # Such a character, or any other control character but a tab and the
        # line breaks, is refused before any line is read.
        self.assertEqual(checker.read_meta("result: [1, 2]", {"result"}), {"result": "[1, 2]"})
        with self.assertRaisesRegex(ValueError, "control character"):
            checker.read_meta("result:\v  [1, 2]", {"result"})
        for char in ("\v", "\f", "\x00", "\x1c", "\x1d", "\x1e", "\x1f", "\x7f", "\x85", "\x9f", " ", " "):
            with self.assertRaisesRegex(ValueError, "control character", msg=repr(char)):
                checker.read_meta(f"result:{char}  [1, 2]", {"result"})
            with self.assertRaisesRegex(ValueError, "control character", msg=repr(char)):
                checker.read_meta(f"custody_group: 55\nresult: [55]{char}\n", self.KEYS)
        # `\r\n`, `\n` and a lone `\r` are YAML's line breaks.
        for newline in ("\r\n", "\n", "\r"):
            text = f"custody_group: 55{newline}result:{newline}  [55]{newline}"
            self.assertEqual(checker.read_meta(text, self.KEYS), {"custody_group": "55", "result": "[55]"}, repr(newline))
            # One break at the end ends the last line; a second leaves a blank one.
            with self.assertRaisesRegex(ValueError, "blank", msg=repr(newline)):
                checker.read_meta(text + newline, self.KEYS)

    def test_only_spaces_and_tabs_are_trimmed(self):
        # YAML's blanks are a space and a tab. Another space, such as U+00A0,
        # is part of the value, so it fails the value's own check rather than
        # being trimmed away.
        meta = checker.read_meta("custody_group: 55\u00a0\nresult: [55\u00a0]\n", self.KEYS)
        self.assertEqual(meta, {"custody_group": "55\u00a0", "result": "[55\u00a0]"})
        with self.assertRaisesRegex(ValueError, "is not a decimal number"):
            checker.decimal_below(meta["custody_group"], 2**64)
        with self.assertRaisesRegex(ValueError, "is not a u64"):
            checker.yaml_list(meta["result"])
        for result in ("[\u00a055]", "[55]\u00a0", "\u00a0[55]", "[55,\u00a056]"):
            value = checker.read_meta(f"custody_group: 55\nresult: {result}\n", self.KEYS)["result"]
            with self.assertRaises(ValueError, msg=repr(result)):
                checker.yaml_list(value)
        self.assertEqual(checker.yaml_list(checker.read_meta("result: [ 55,\t56 ]\t", {"result"})["result"]), "55,56")

    def test_a_result_list_is_read_strictly(self):
        self.assertEqual(checker.yaml_list("[]"), "-")
        self.assertEqual(checker.yaml_list("[ 1, 2 ]"), "1,2")
        for text in ("[3,,4]", "3, 4", "12, 34", "[3, 4", "3, 4]", "[3, x]", "[3, 4,]", "[-1]", "[+1]"):
            with self.assertRaises(ValueError, msg=text):
                checker.yaml_list(text)


class VectorLines(unittest.TestCase):
    """`ethlib_vectors.txt` is read line by line and word by word as
    `ethlib_vectors.rs` reads it, so the two cannot see different rows."""

    def test_a_line_ends_only_at_a_line_feed(self):
        self.assertEqual(checker.vector_lines("a b\r\nc\n"), ["a b", "c"])
        self.assertEqual(checker.vector_lines("a\n\nb"), ["a", "", "b"])
        # str.splitlines would also break at these, and Rust's trim and
        # split_whitespace read some as blanks: refused, wherever they are.
        for char in ("\v", "\f", "\r", "\x00", "\x1c", "\x1f", "\x7f", "\x85", "\x9f"):
            for text in (f"custody_columns group=1{char} columns=1\n", f"# {char}x\n", f"a\n{char}"):
                with self.assertRaisesRegex(ValueError, "control character", msg=repr(text)):
                    checker.vector_lines(text)

    def test_words_are_separated_by_spaces_and_tabs_only(self):
        with tempfile.TemporaryDirectory() as scratch:
            vectors = pathlib.Path(scratch, "vectors.txt")
            vectors.write_text("# c\r\n custody_columns\tgroup=1  columns=1\u00a0 \r\n", encoding="utf-8")
            with mock.patch.object(checker, "VECTORS", vectors):
                self.assertEqual(checker.read_vectors(), [(2, "custody_columns", {"group": "1", "columns": "1\u00a0"})])
            vectors.write_text("custody_columns group=1\v columns=1\n", encoding="utf-8")
            with mock.patch.object(checker, "VECTORS", vectors), self.assertRaisesRegex(SystemExit, "control character"):
                checker.read_vectors()
        self.assertIn("is not a u64", " ".join(checker.schema_problems("custody_columns", {"group": "1", "columns": "1\u00a0"})))

    def test_a_lone_carriage_return_on_disk_is_refused(self):
        # Read as bytes, not with universal newlines, so a lone `\r` reaches
        # vector_lines as itself and is refused rather than read as `\n`.
        with tempfile.TemporaryDirectory() as scratch:
            vectors = pathlib.Path(scratch, "vectors.txt")
            for raw in (b"custody_columns group=1 columns=1\rcustody_columns group=2 columns=2\n", b"# c\r", b"\r"):
                vectors.write_bytes(raw)
                with mock.patch.object(checker, "VECTORS", vectors), self.assertRaisesRegex(SystemExit, "control character", msg=raw):
                    checker.read_vectors()
            vectors.write_bytes(b"custody_columns group=1 columns=1\r\n")
            with mock.patch.object(checker, "VECTORS", vectors):
                self.assertEqual(checker.read_vectors(), [(1, "custody_columns", {"group": "1", "columns": "1"})])
            vectors.write_bytes(b"custody_columns group=1 columns=\xff\n")
            with mock.patch.object(checker, "VECTORS", vectors), self.assertRaisesRegex(SystemExit, "utf-8"):
                checker.read_vectors()


class AnchorMatching(unittest.TestCase):
    """A consensus-specs row that breaks the vectors file's schema is reported
    with its schema problem, and the anchor match names it instead of reading
    a field it lacks."""

    class Stub:
        """A checkout holding one mainnet `get_custody_groups` case."""

        SUITE = checker.anchor_suite("mainnet", "get_custody_groups")

        def __init__(self, meta: str):
            self.meta, self.root, self.commit = meta, pathlib.Path("/stub"), "0" * 40

        def names(self, path: str) -> list:
            return ["get_custody_groups_1"] if path == self.SUITE else []

        def read(self, path: str) -> str:
            if path != f"{self.SUITE}/get_custody_groups_1/meta.yaml":
                raise checker.CheckoutError(f"{path}: not in the stub")
            return self.meta

    def test_a_malformed_pinned_row_is_reported_not_raised(self):
        groups = checker.custody_answer(lambda: checker.get_custody_groups(1, 1))
        meta = f"node_id: 1\ncustody_group_count: 1\nresult: [{groups.replace(',', ', ')}]\n"
        case = "consensus-specs/get_custody_groups_1"
        node_id = "0x" + "00" * 31 + "01"
        for broken, needle in (
            ({"count": "1", "groups": groups}, "no `node_id`"),
            ({"node_id": "0x01", "count": "1", "groups": groups}, "`node_id`: `0x01` is not 32 bytes"),
            ({"node_id": node_id, "groups": groups}, "no `count`"),
            ({"node_id": node_id, "count": "01", "groups": groups}, "`count`: `01` is not a u64"),
        ):
            vectors = [(7, "custody_groups", {"case": case, **broken})]
            stderr = io.StringIO()
            with mock.patch.object(checker, "read_vectors", return_value=vectors), mock.patch.object(
                checker, "open_checkout", return_value=(self.Stub(meta), [], None)
            ), mock.patch.object(checker, "fingerprint_problems", return_value=([], 0)), mock.patch.object(
                checker, "constant_problems", return_value=([], 0)
            ), mock.patch.object(sys, "argv", ["check_ethlib_diff.py", "--ethlib-root", "/stub"]), contextlib.redirect_stderr(
                stderr
            ), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(checker.main(), 1, broken)
            self.assertIn(needle, stderr.getvalue(), broken)
            self.assertIn(f"{case} is pinned by a row that breaks the file's schema", stderr.getvalue(), broken)
        # The same row, whole, matches EthLib's case.
        vectors = [(7, "custody_groups", {"case": case, "node_id": node_id, "count": "1", "groups": groups})]
        problems, replayed = checker.check_anchors(self.Stub(meta), vectors)
        self.assertEqual(replayed, 1)
        self.assertEqual([problem for problem in problems if case in problem], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
