import unittest
from ipaddress import IPv4Address

from arpscout.analyzer import analyze
from arpscout.models import Reply


class AnalyzerTests(unittest.TestCase):
    def test_random_mac_flag(self):
        hosts = analyze([Reply(IPv4Address("10.0.0.1"), "02:11:22:33:44:55")], "/missing/oui.csv")
        self.assertIn("random_mac", hosts[0].flags)

    def test_ip_conflict(self):
        replies = [
            Reply(IPv4Address("10.0.0.1"), "00:11:22:33:44:55"),
            Reply(IPv4Address("10.0.0.1"), "00:11:22:33:44:66"),
        ]
        hosts = analyze(replies, "/missing/oui.csv")
        self.assertIn("ip_conflict", hosts[0].flags)
