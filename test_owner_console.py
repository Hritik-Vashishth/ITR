import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from scripts import owner_console as ui


class ConsoleTests(unittest.TestCase):
    def test_only_entered_commands_are_captured(self):
        lines = iter(["echo probe", ":status", ":begin", "printf one", "printf two", ":end", "exit"])
        called, shown = [], []
        with patch.object(ui, "run_status", return_value="CONNECTED | authenticated private bridge polling"):
            ui.console("fixture", reader=lambda _: next(lines), writer=shown.append,
                       capture=lambda line: called.append(line) or 0)
        self.assertEqual(called, ["echo probe", "printf one\nprintf two"])
        self.assertTrue(any("CONNECTED" in s for s in shown))

    def test_expired_scope_does_not_capture(self):
        with patch.object(ui, "run_status", return_value="OFF | no ready owned listener"):
            ui.console("fixture", reader=lambda _: "echo no", writer=lambda _: None,
                       capture=lambda _: self.fail("capture after lease expiry"))

    def test_startup_hook_backup_and_idempotence(self):
        with tempfile.TemporaryDirectory() as d, patch.object(ui, "checked_runner", return_value="/fixture/run"):
            home = Path(d)
            rc = home / ".zshrc"
            rc.write_bytes(b"# existing\nfunction itr() { print old; }\n")
            old = rc.read_bytes()
            backup = ui.install("fixture", home, b"source", sys.executable)
            self.assertEqual(Path(backup).read_bytes(), old)
            updated = rc.read_bytes()
            self.assertIn(old, updated)
            self.assertTrue(updated.endswith(b' "$@"; }\n'))
            self.assertIsNone(ui.install("fixture", home, b"source", sys.executable))
            self.assertEqual(rc.read_bytes(), updated)
            with self.assertRaises(ValueError):
                ui.install("fixture", home, b"tampered", sys.executable)

    def test_startup_symlink_held(self):
        with tempfile.TemporaryDirectory() as d, patch.object(ui, "checked_runner", return_value="/fixture/run"):
            home = Path(d)
            target = home / "original"
            target.write_text("original")
            (home / ".zshrc").symlink_to(target)
            with self.assertRaises(ValueError):
                ui.install("fixture", home, b"source", sys.executable)
            self.assertEqual(target.read_text(), "original")

    def test_console_start_and_owned_off(self):
        child = Mock()
        child.poll.return_value = None
        with patch.object(ui.sys.stdin, "isatty", return_value=True), \
             patch.object(ui.sys.stdout, "isatty", return_value=True), \
             patch.object(ui, "run_status", side_effect=["OFF | no ready owned listener", "CONNECTED | authenticated private bridge polling"]), \
             patch.object(ui.subprocess, "Popen", return_value=child) as spawn, \
             patch.object(ui.subprocess, "call", return_value=0) as call, \
             patch.object(ui, "console") as prompt:
            ui.start("fixture")
        spawn.assert_called_once_with(["fixture", "on", "--session"])
        prompt.assert_called_once_with("fixture")
        call.assert_called_once_with(["fixture", "off"])
        child.wait.assert_called_once_with(timeout=40)

    def test_existing_listener_not_stopped(self):
        with patch.object(ui.sys.stdin, "isatty", return_value=True), \
             patch.object(ui.sys.stdout, "isatty", return_value=True), \
             patch.object(ui, "run_status", return_value="CONNECTED | authenticated private bridge polling"), \
             patch.object(ui.subprocess, "Popen") as spawn, \
             patch.object(ui.subprocess, "call") as call:
            with self.assertRaises(ValueError):
                ui.start("fixture")
        spawn.assert_not_called()
        call.assert_not_called()

    def test_status_truth(self):
        self.assertFalse(ui.ready("LOCAL READY | checking native transport"))
        self.assertTrue(ui.ready("LOCAL READY | transport offline/unverified; durable evidence retained"))
        self.assertTrue(ui.ready("CONNECTED | authenticated private bridge polling"))
        self.assertFalse(ui.ready("OFF | no ready owned listener"))


if __name__ == "__main__":
    unittest.main()
