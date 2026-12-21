import contextlib
import datetime as dt
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import scoped_relay as relay
import itr_v2 as wire


class OwnerRelayTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.addCleanup(patch.stopall)
        patch.multiple(relay, REPO="test/private", ISSUE=1, ACCOUNT="owner", ACCOUNT_ID=11).start()
        self.clock = dt.datetime(2026, 1, 1, 0, 4, tzinfo=dt.timezone.utc)
        self.config = {
            "repo": relay.REPO, "issue": relay.ISSUE, "requester": relay.ACCOUNT,
            "requester_id": relay.ACCOUNT_ID, "enabled_at": "2026-01-01T00:00:00Z",
        }
        relay.save(self.root / "config.json", self.config)
        relay.save(self.root / "state.json", {"cursor": 0, "status": "installed"})
        self.entry = relay.prepare(self.root, "session")
        self.scope = self.root / "scopes" / self.entry["scope"]
        self.request = {"id": 23, "body": relay.watch.REQUEST,
                        "user": {"login": relay.ACCOUNT, "id": relay.ACCOUNT_ID},
                        "created_at": "2026-01-01T00:03:00Z",
                        "updated_at": "2026-01-01T00:03:00Z"}
        self.issue_url = f"https://api.github.com/repos/{relay.REPO}/issues/1"
        self.comments = {}
        self.failure = None
        self.post_count = 0
        patch.object(relay.watch, "now", return_value=self.clock).start()
        patch.object(relay.itr, "gh", side_effect=self.api).start()

    def api(self, *args, payload=None):
        endpoint = args[3]
        if endpoint == f"repos/{relay.REPO}":
            if self.failure == "preflight":
                raise subprocess.TimeoutExpired("fixture", 1)
            return json.dumps({"private": True, "visibility": "private", "full_name": relay.REPO})
        if "--method" in args:
            self.post_count += 1
            cid = 1000 + self.post_count
            self.comments[cid] = {"id": cid, "body": json.loads(payload)["body"],
                                  "issue_url": self.issue_url, "user": self.request["user"],
                                  "created_at": self.request["created_at"],
                                  "updated_at": self.request["updated_at"]}
            if self.failure == "ambiguous":
                raise subprocess.TimeoutExpired("fixture", 1)
            return json.dumps({"id": cid})
        return json.dumps(self.comments[int(endpoint.rsplit("/", 1)[1])])

    def poll(self, *requests):
        with contextlib.redirect_stdout(io.StringIO()):
            return relay.process(self.root, self.scope, self.config, requests, lambda: None)

    def test_terminal_lifetime_not_fifteen_minutes(self):
        with patch.object(relay.time, "monotonic", return_value=self.entry["start"] + 86400), \
             patch.object(relay.time, "time", return_value=self.entry["wall"] + 86400):
            self.assertEqual(relay.active(self.root), self.entry)
        with patch.object(relay, "owner_live", return_value=False):
            with self.assertRaises(relay.Stopped):
                relay.active(self.root)
        relay.off(self.root)
        with self.assertRaises(relay.Stopped):
            relay.active(self.root)

    def test_launch_lease_unchanged(self):
        relay.off(self.root)
        launch_entry = relay.prepare(self.root, "launch")
        with patch.object(relay.time, "monotonic", return_value=launch_entry["start"] + 901):
            with self.assertRaises(relay.Stopped):
                relay.active(self.root)

    def test_offline_queue_recovery_and_correlated_receipt(self):
        self.failure = "preflight"
        self.assertFalse(self.poll(self.request))
        self.assertEqual(relay.watch.state(self.root)["status"], "queued")
        saved = relay.watch.read_json(self.scope / "outbox/23.json")
        self.assertIn("NO_CAPTURE", saved["text"])
        self.assertEqual(relay.prepare(self.root, "session"), self.entry)
        self.failure = None
        self.assertTrue(self.poll(self.request))
        self.assertTrue(self.poll(self.request))
        state = relay.watch.state(self.root)
        output = io.BytesIO()
        wire.retrieve(relay.REPO, 1, state["receipt"], output)
        self.assertEqual((state["receipt"], self.post_count), (1002, 2))
        self.assertEqual(relay.itr.digest(output.getvalue()), state["sha256"])
        self.assertTrue(output.getvalue().startswith(b"ITR snapshot request 23\n"))
        relay.off(self.root)
        self.assertIsNone(relay.status(self.root))
        self.assertEqual(relay.watch.state(self.root), state)
        self.assertTrue((self.scope / "outbox/23.json").exists())

    def test_ambiguous_post_never_repeated(self):
        self.failure = "ambiguous"
        self.assertFalse(self.poll(self.request))
        self.failure = None
        for _ in range(3):
            self.assertFalse(self.poll(self.request))
        self.assertEqual(self.post_count, 1)
        self.assertEqual(relay.watch.state(self.root)["status"], "delivery-unconfirmed")

    def test_invalid_and_expired_requests_do_not_post(self):
        variants = (
            {"user": {"login": relay.ACCOUNT, "id": 1}},
            {"body": relay.watch.REQUEST + "\nextra"},
            {"updated_at": "2026-01-01T00:04:00Z"},
            {"created_at": "2025-12-31T23:55:00Z", "updated_at": "2025-12-31T23:55:00Z"},
        )
        self.assertTrue(self.poll(*({**self.request, **change} for change in variants)))
        self.assertEqual(relay.watch.state(self.root)["cursor"], 0)
        self.failure = "preflight"
        self.assertFalse(self.poll(self.request))
        self.failure = None
        with patch.object(relay.watch, "now", return_value=self.clock + dt.timedelta(minutes=6)):
            self.assertTrue(self.poll(self.request))
        self.assertEqual(self.post_count, 0)
        self.assertEqual(relay.watch.state(self.root)["status"], "expired-or-rejected")

    def test_blocked_capture_is_not_queued_as_raw_data(self):
        relay.save(self.scope / "capture.json", {
            "state": "completed", "updated": "fixture", "exit": 0,
            "truncated": False, "blocked": True, "tail": "screening-test-marker"})
        self.assertTrue(self.poll(self.request))
        item = relay.watch.read_json(self.scope / "outbox/23.json")
        self.assertIn("BLOCKED", item["text"])
        self.assertNotIn("screening-test-marker", item["text"])
