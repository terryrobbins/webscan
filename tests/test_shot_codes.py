"""Choosing which status codes are pictured. No browser is started."""
import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webscan_cli
import webscan_job
import webscan_resume
import webscan_shots
from webscan_config import SHOT_CODES
from webscan_shots import explain, parse_shot_codes


class Parsing(unittest.TestCase):
    def test_only_codes_that_can_be_pictured_are_kept(self):
        self.assertEqual(parse_shot_codes([403, "200", 403, 304, 100, "x", None, 999]), (200, 403))

    def test_nothing_usable_means_200(self):
        for value in (None, [], "403", {}, [304]):
            self.assertEqual(parse_shot_codes(value), (200,), value)

    def test_only_real_redirects_can_be_chosen(self):
        self.assertEqual([c for c in SHOT_CODES if 300 <= c < 400], [301, 302, 303, 307, 308])

    def test_sign_in_box_is_explained(self):
        self.assertIn("sign-in box", explain("net::ERR_INVALID_AUTH_CREDENTIALS"))
        self.assertEqual(explain("timed out"), "timed out")


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(self.server.code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


class Job(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.servers = []
        for code in (200, 401, 403):
            server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
            server.code = code
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.servers.append(server)
        self.web = [(s.server_address[1], "http") for s in self.servers]
        self.pictured = []
        patches = [mock.patch.object(webscan_job, "SCANS_DIR", Path(self.dir.name)),
                   mock.patch.object(webscan_shots, "BROWSER", "browser"),
                   mock.patch.object(webscan_shots, "take_screenshot", self.fake)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def fake(self, url, out_path, timeout=25, ip=""):
        self.pictured.append(url)
        return True

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        self.dir.cleanup()

    def scan(self, shot_codes, shots=True, codes=(200, 401, 403)):
        job = webscan_job.ScanJob("127.0.0.1", "", 1, 1, 2, "t", codes, self.web, {}, shots, True, 1, False,
                                  shot_codes)
        job.run()
        by_port = {s.server_address[1]: s.code for s in self.servers}
        return job, sorted(by_port[int(u.split(":")[2].strip("/"))] for u in self.pictured)

    def test_default_pictures_only_200(self):
        self.assertEqual(self.scan((200,))[1], [200])

    def test_chosen_codes_are_pictured(self):
        self.assertEqual(self.scan((401, 403))[1], [401, 403])

    def test_nothing_is_pictured_with_screenshots_off(self):
        self.assertEqual(self.scan((200, 401, 403), shots=False)[1], [])

    def test_unrecorded_code_is_said_in_the_log(self):
        job, got = self.scan((200, 503), codes=(200,))
        self.assertEqual(got, [200])
        self.assertTrue(any("not pictured: HTTP 503" in line for line in job.logs))

    def test_choice_is_saved_for_resume_and_old_saves_still_load(self):
        job, _ = self.scan((200, 403))
        state = webscan_resume.state_path(Path(self.dir.name), job.filename)
        job.save()          # a finished scan removes its resume file; write it again, as a stop would leave it
        self.assertEqual(json.loads(state.read_text())["settings"]["shot_codes"], [200, 403])
        job.file_lock = None
        resumed = webscan_job.ScanJob.resume(job.filename)
        self.assertEqual(resumed.shot_codes, (200, 403))
        resumed.file_lock.release()
        saved = json.loads(state.read_text())
        del saved["settings"]["shot_codes"]
        state.write_text(json.dumps(saved))
        old = webscan_job.ScanJob.resume(job.filename)
        self.assertEqual(old.shot_codes, (200,))
        old.file_lock.release()


class CommandLine(unittest.TestCase):
    def job(self, *argv):
        parser = webscan_cli.build_parser()
        return webscan_cli.make_job(parser.parse_args(["192.0.2.1", *argv]), parser)

    def refused(self, *argv):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            self.job(*argv)
        return err.getvalue()

    def test_chosen_codes_are_also_recorded(self):
        job = self.job("--screenshots", "--screenshot-codes", "403,401")
        self.assertEqual((job.shot_codes, job.codes), ((401, 403), (200, 401, 403)))

    def test_default_changes_nothing(self):
        job = self.job()
        self.assertEqual((job.shot_codes, job.codes), ((200,), (200,)))

    def test_bad_choices_are_refused(self):
        self.assertIn("must be from", self.refused("--screenshots", "--screenshot-codes", "304"))
        self.assertIn("numbers", self.refused("--screenshots", "--screenshot-codes", "abc"))
        self.assertIn("needs --screenshots", self.refused("--screenshot-codes", "403"))


if __name__ == "__main__":
    unittest.main()
