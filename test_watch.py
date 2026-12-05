import datetime as dt, tempfile, unittest, os
from pathlib import Path
from unittest.mock import patch
import itr_watch as w
from itr_recovery import save

class WatchTests(unittest.TestCase):
    def setUp(self):
        self.clock=dt.datetime(2026,1,1,0,4,tzinfo=dt.timezone.utc)
        self.cfg={"repo":"test/private","issue":1,"requester":"owner","requester_id":11,"enabled_at":"2026-01-01T00:00:00Z"}
        self.c={"id":23,"body":w.REQUEST,"user":{"login":"owner","id":11},"created_at":"2026-01-01T00:03:00Z","updated_at":"2026-01-01T00:03:00Z"}
    def test_exact_authorized_fresh_request(self):
        self.assertTrue(w.validate_request(self.c,self.cfg,0,self.clock))
        for change in ({"body":w.REQUEST+"\nls"},{"user":{"login":"other","id":11}},{"user":{"login":"owner","id":12}},{"updated_at":"2026-01-01T00:04:00Z"},{"created_at":"2025-12-31T23:00:00Z","updated_at":"2025-12-31T23:00:00Z"}):
            self.assertFalse(w.validate_request({**self.c,**change},self.cfg,0,self.clock))
        self.assertFalse(w.validate_request(self.c,self.cfg,23,self.clock))
    def test_missing_and_blocked_capture(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            self.assertIn(b"NO_CAPTURE",w.snapshot(p,23))
            save(p/"capture.json",{"state":"completed","updated":"now","exit":0,"truncated":False,"blocked":True,"tail":"hidden"})
            self.assertIn(b"BLOCKED",w.snapshot(p,23))
            self.assertNotIn(b"hidden",w.snapshot(p,23))
    def test_success_claim_and_replay(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);save(p/"state.json",{"cursor":0})
            with patch.object(w,"fetch",return_value=[self.c]),patch.object(w,"now",return_value=self.clock),patch.object(w,"deliver",return_value=999) as deliver:
                w.cycle(p,self.cfg);w.cycle(p,self.cfg)
                self.assertEqual(deliver.call_count,1)
                self.assertEqual(w.state(p),{"cursor":23,"status":"delivered","receipt":999})
    def test_failed_post_not_repeated(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);save(p/"state.json",{"cursor":0})
            with patch.object(w,"fetch",return_value=[self.c]),patch.object(w,"now",return_value=self.clock),patch.object(w,"deliver",side_effect=ValueError("uncertain")) as deliver:
                w.cycle(p,self.cfg);w.cycle(p,self.cfg)
                self.assertEqual(deliver.call_count,1)
                self.assertEqual(w.state(p)["status"],"delivery-unconfirmed")
    def test_second_screen(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            save(p/"capture.json",{"state":"completed","updated":"now","exit":0,"truncated":False,"blocked":False,"tail":"ghp_"+"x"*40})
            self.assertIn(b"BLOCKED",w.snapshot(p,23))
            self.assertNotIn(b"ghp_",w.snapshot(p,23))
