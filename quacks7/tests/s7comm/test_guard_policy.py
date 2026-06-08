# -*- coding: utf-8 -*-
#
# QuackS7 - Tests for dangerous S7comm operation guard policy.
#

import importlib
import unittest
from types import SimpleNamespace


DANGEROUS_CATEGORIES = (
    "variable_write",
    "block_download",
    "block_activation",
    "block_delete",
    "memory_compress",
    "ram_to_rom",
    "plc_restart",
    "plc_stop",
    "pi_service",
    "legacy_password_transmit",
)


def _guards_module():
    return importlib.import_module("quacks7.s7comm.guards")


def _dangerous_policy():
    return getattr(_guards_module(), "DangerousPolicy")


def _guard_decision():
    return getattr(_guards_module(), "GuardDecision")


def _check_allowed():
    return getattr(_guards_module(), "check_allowed")


def _session(policy=None):
    if policy is None:
        return SimpleNamespace()
    return SimpleNamespace(dangerous_policy=policy)


class GuardDecisionConstructionTest(unittest.TestCase):

    def test_blocked_decision_names_operation_category_and_transmission_state(self):
        decision = _guard_decision()(
            allowed=False,
            category="plc_stop",
            operation="plc_control.stop",
            reason="dangerous capability category disabled",
            transmitted=False,
        )

        self.assertIs(decision.allowed, False)
        self.assertEqual(decision.category, "plc_stop")
        self.assertEqual(decision.operation, "plc_control.stop")
        self.assertIn("disabled", decision.reason)
        self.assertIs(decision.transmitted, False)

    def test_explicit_allowed_decision_names_category_and_can_transmit(self):
        decision = _guard_decision()(
            allowed=True,
            category="variable_write",
            operation="write_var",
            reason="dangerous capability category enabled",
            transmitted=True,
        )

        self.assertIs(decision.allowed, True)
        self.assertEqual(decision.category, "variable_write")
        self.assertEqual(decision.operation, "write_var")
        self.assertIn("enabled", decision.reason)
        self.assertIs(decision.transmitted, True)


class DangerousPolicyDefaultDenyTest(unittest.TestCase):

    def test_every_dangerous_category_is_disabled_by_default(self):
        policy = _dangerous_policy()()

        self.assertEqual(set(policy.enabled_categories), set())
        for category in DANGEROUS_CATEGORIES:
            operation = "%s.default_probe" % (category,)
            with self.subTest(category=category):
                decision = _check_allowed()(_session(policy), category, operation)

                self.assertIs(decision.allowed, False)
                self.assertEqual(decision.category, category)
                self.assertEqual(decision.operation, operation)
                self.assertIn("disabled", decision.reason)
                self.assertIs(decision.transmitted, False)

    def test_missing_session_policy_is_default_deny_before_transmit(self):
        decision = _check_allowed()(_session(), "block_download", "download_block")

        self.assertIs(decision.allowed, False)
        self.assertEqual(decision.category, "block_download")
        self.assertEqual(decision.operation, "download_block")
        self.assertIn("disabled", decision.reason)
        self.assertIs(decision.transmitted, False)


class DangerousPolicyCategoryScopeTest(unittest.TestCase):

    def test_enabled_categories_are_preserved_as_category_scope(self):
        policy = _dangerous_policy()(enabled_categories={
            "block_download",
            "plc_stop",
        })

        self.assertEqual(
            set(policy.enabled_categories),
            {"block_download", "plc_stop"},
        )

    def test_enabling_one_category_does_not_allow_another_category(self):
        policy = _dangerous_policy()(enabled_categories={"variable_write"})

        write_decision = _check_allowed()(
            _session(policy),
            "variable_write",
            "write_var",
        )
        download_decision = _check_allowed()(
            _session(policy),
            "block_download",
            "request_download",
        )

        self.assertIs(write_decision.allowed, True)
        self.assertEqual(write_decision.category, "variable_write")
        self.assertEqual(write_decision.operation, "write_var")
        self.assertIs(write_decision.transmitted, True)
        self.assertIs(download_decision.allowed, False)
        self.assertEqual(download_decision.category, "block_download")
        self.assertEqual(download_decision.operation, "request_download")
        self.assertIs(download_decision.transmitted, False)

    def test_each_explicitly_enabled_category_allows_its_own_operation(self):
        policy = _dangerous_policy()(enabled_categories={
            "block_download",
            "plc_stop",
        })

        cases = (
            ("block_download", "request_download"),
            ("plc_stop", "plc_control.stop"),
        )
        for category, operation in cases:
            with self.subTest(category=category):
                decision = _check_allowed()(_session(policy), category, operation)

                self.assertIs(decision.allowed, True)
                self.assertEqual(decision.category, category)
                self.assertEqual(decision.operation, operation)
                self.assertIn("enabled", decision.reason)
                self.assertIs(decision.transmitted, True)


if __name__ == "__main__":
    unittest.main()
