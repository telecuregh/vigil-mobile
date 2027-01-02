import importlib.util
from pathlib import Path
from subprocess import CompletedProcess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("qa_mail", Path(__file__).resolve().parents[1] / "qa_mail.py")
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)


class MailQaTests(unittest.TestCase):
    def test_default_is_offline(self):
        self.assertEqual(qa.options(), {"suite": "mailFixtures"})
        with patch.object(qa.subprocess, "run", side_effect=[
                CompletedProcess([], 0, "device"), CompletedProcess([], 0, "Active default network: 31")]) as adb:
            with self.assertRaises(ValueError):
                qa.run("emulator-5123", qa.options())
            self.assertEqual(adb.call_count, 2)

    def test_live_requires_selection_and_private_address(self):
        for fields in [(None, "ABCDEF123456", None), ("imap", "a/b", "qa@example.org"),
                       ("gmail", "ABCDEF123456", None), ("unknown", "ABCDEF123456", "qa@example.org")]:
            with self.assertRaises(ValueError):
                qa.options(*fields)
        args = qa.options("gmail", "ABCDEF123456", "qa@example.org")
        self.assertNotIn("qa@example.org", str(args))
        self.assertEqual(args["suite"], "mailLive")
        self.assertEqual(len(args["target"]), 64)

    def test_completion_requires_matching_suite(self):
        proof = "INSTRUMENTATION_RESULT: mailFixtures=passed\nINSTRUMENTATION_RESULT: suite=completed\nINSTRUMENTATION_CODE: -1"
        self.assertTrue(qa.verify(CompletedProcess([], 0, proof), "mailFixtures"))
        self.assertFalse(qa.verify(CompletedProcess([], 0, proof), "mailLive"))
        self.assertFalse(qa.verify(CompletedProcess([], 0, proof + "\nINSTRUMENTATION_FAILED"), "mailFixtures"))
        self.assertFalse(qa.verify(CompletedProcess([], 0, "INSTRUMENTATION_CODE: -1"), "mailFixtures"))
