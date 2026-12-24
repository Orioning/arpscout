import tempfile
import unittest
from ipaddress import IPv4Address

from arpscout.targets import resolve_targets, ScopeError


class TargetTests(unittest.TestCase):
    def test_scope_and_exclusion(self):
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as fh:
            fh.write("192.168.1.0/30\n!192.168.1.2\n")
            path = fh.name
        targets = resolve_targets("192.168.1.1,192.168.1.2", path, randomize=False)
        self.assertEqual(targets, [IPv4Address("192.168.1.1")])

    def test_outside_scope_rejected(self):
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as fh:
            fh.write("10.0.0.0/24\n")
            path = fh.name
        with self.assertRaises(ScopeError):
            resolve_targets("10.0.1.1", path, randomize=False)
