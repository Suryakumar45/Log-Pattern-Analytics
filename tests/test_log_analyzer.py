import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from log_analyzer import Config, analyse, parse_line  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


class TestParsing(unittest.TestCase):
    def test_apache_line(self):
        e = parse_line('1.2.3.4 - - [25/Dec/2026:10:00:00 +0530] '
                       '"GET /index HTTP/1.1" 200 512 "-" "Mozilla/5.0"')
        self.assertEqual((e.ip, e.method, e.path, e.status),
                         ("1.2.3.4", "GET", "/index", 200))

    def test_ssh_failed_login(self):
        e = parse_line("Dec 25 10:15:01 server sshd[1]: Failed password "
                       "for admin from 203.0.113.9 port 22 ssh2")
        self.assertTrue(e.failed_login)
        self.assertEqual(e.user, "admin")

    def test_garbage_line_skipped(self):
        self.assertIsNone(parse_line("this is not a log line"))


class TestDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = analyse(ROOT / "sample_logs" / "sample.log", Config())
        cls.types = {d["attack_type"] for d in cls.report["detections"]}

    def test_all_sample_attacks_detected(self):
        for expected in ("Brute Force Login", "SQL Injection",
                         "Cross-Site Scripting (XSS)", "Directory Traversal",
                         "Sensitive File Probing", "Directory / Path Probing",
                         "Known Scanner Tool"):
            self.assertIn(expected, self.types)

    def test_normal_user_not_flagged(self):
        self.assertNotIn("192.168.1.10", self.report["threat_scores"])

    def test_main_attacker_scores_critical(self):
        score = self.report["threat_scores"]["203.0.113.5"]
        self.assertEqual(score["level"], "Critical")
        self.assertLessEqual(score["score"], 100)


if __name__ == "__main__":
    unittest.main()
