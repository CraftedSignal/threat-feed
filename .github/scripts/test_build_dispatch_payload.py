"""Which new briefs subscribers hear about.

A brief can reach the site long after its vulnerability became public. On
2 January 2027 a repair released 232 briefs in one day, 199 of them more than
three days late, and every one was announced as new. The ways the age limit can
fail, written before the code:

1. an advisory about a vulnerability that has been public for weeks is announced
2. a recent one is not, also when the same brief lists old ones
3. an old one that is exploited, or a threat report that mentions it, is not
4. the CVE service is down, slow or does not know the ID, and a brief is lost or
   the announcement of the whole batch fails
5. nobody can see what was left out
"""
import contextlib
import importlib.util
import io
import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("payload", Path(__file__).resolve().parent / "build-dispatch-payload.py")
payload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(payload)

OLD, RECENT, UNKNOWN, BROKEN, CUT_OFF, NO_ZONE = ("CVE-2026-000%d" % n for n in range(1, 7))


def days_ago(days: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class CVEService(BaseHTTPRequestHandler):
    """Answers like cveawg.mitre.org."""

    def do_GET(self):
        cve = self.path.rsplit("/", 1)[1]
        dates = {OLD: days_ago(7.1), RECENT: days_ago(6.9), CUT_OFF: days_ago(30), NO_ZONE: "2021-03-04T05:06:07"}
        if cve == BROKEN:
            status, body = 200, b"<html>maintenance</html>"
        elif cve in dates:
            status, body = 200, json.dumps({"cveMetadata": {"cveId": cve, "datePublished": dates[cve]}}).encode()
        else:
            status, body = 404, b'{"error":"CVE_RECORD_DNE"}'
        self.send_response(status)
        self.send_header("Content-Length", str(len(body) + (100 if cve == CUT_OFF else 0)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class AnnouncedBriefs(unittest.TestCase):
    def setUp(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), CVEService)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = "http://127.0.0.1:%d/api/cve/" % server.server_port

    def announce(self, frontmatter: str, url: str | None = None) -> tuple[list[str], str]:
        """Runs the script on one brief; returns the announced slugs and its log."""
        out, log = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            brief = Path(directory) / "brief.md"
            brief.write_text("---\nslug: test-brief\ntitle: Test\n" + frontmatter + "---\n", encoding="utf-8")
            with mock.patch.object(payload, "CVE_API", url or self.url), mock.patch("sys.stdin", io.StringIO(str(brief) + "\n")), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(log):
                self.assertEqual(payload.main(), 0)
        return [b["slug"] for b in json.loads(out.getvalue())["briefs"]], log.getvalue()

    def advisory(self, *cves: str, kev: str = "false", extra: str = "") -> str:
        return "type: advisory\n" + extra + "cves:\n" + "".join('  - id: %s\n    kev_status: "%s"\n' % (c, kev) for c in cves)

    def test_old_vulnerability_is_no_news(self):
        announced, log = self.announce(self.advisory(OLD))
        self.assertEqual(announced, [])
        self.assertIn("test-brief", log)
        self.assertIn(OLD, log)
        self.assertEqual(self.announce(self.advisory(NO_ZONE))[0], [])

    def test_everything_else_is_announced(self):
        for name, frontmatter in {
            "recent": self.advisory(RECENT),
            "one of several is recent": self.advisory(OLD, RECENT),
            "old but exploited": self.advisory(OLD, extra="exploited: true\n"),
            "old but in the KEV catalog": self.advisory(OLD, kev="true"),
            "threat report about an old one": self.advisory(OLD).replace("type: advisory", "type: threat"),
            "advisory without a CVE": "type: advisory\n",
            "unknown to the CVE service": self.advisory(UNKNOWN),
            "one date is missing": self.advisory(OLD, UNKNOWN),
            "answer that is no record": self.advisory(BROKEN),
            "answer that breaks off": self.advisory(CUT_OFF),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.announce(frontmatter)[0], ["test-brief"])

    def test_brief_is_announced_when_the_cve_service_is_down(self):
        self.assertEqual(self.announce(self.advisory(OLD), "http://127.0.0.1:1/api/cve/")[0], ["test-brief"])

    def test_brief_is_announced_when_the_cve_service_is_slow(self):
        with mock.patch.object(payload, "CVE_API_SECONDS", 0):
            self.assertEqual(self.announce(self.advisory(OLD))[0], ["test-brief"])


if __name__ == "__main__":
    unittest.main()
