"""Synthetic times, real SQLite round trip, signatures and file inspection."""
from unittest.mock import patch
import unittest
import tempfile
from pathlib import Path

import gate
from collect import report
from inspect_lab import inspect


class Boundary(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.r = Path(directory.name)/'lab'
        gate.init(self.r)

    def call(self, role, *args):
        return gate.execute(self.r, (self.r/(role+'.token')).read_bytes(), *args)

    def test_dispatch_equality(self):
        with patch('gate.tick', return_value=240.000000002):
            q = self.call('dispatch', 'issue', 'batch')
        with patch('gate.tick', return_value=270.000000002):
            result = self.call('dispatch', 'run', 'batch', q['nonce'], report(self.r, q))
        self.assertEqual(result, 'expired')
        inspect(self.r, [], 'HOLD')

    def test_repair_equality(self):
        profile = self.r/'profile'
        profile.write_bytes(b'damaged')
        with patch('gate.tick', return_value=240.000000002), patch('channel.WORKER', self.r/'gone'):
            self.assertEqual(self.call('repair', 'restore'), 'appraiser-offline')
        with patch('gate.tick', return_value=270.000000002):
            self.assertEqual(self.call('custodian', 'rescue'), 'window-expired')
        self.assertEqual(profile.read_bytes(), b'damaged')
        inspect(self.r, [], 'HOLD', False)
