#!/usr/bin/env python3
"""Unit tests for ASN encoder range handling (sipa/asmap#14)."""
import io
import sys
import unittest
from contextlib import redirect_stderr

import buildmap
from buildmap import ASN_MAX, ASN_MIN, EncodeASN, Parse


class EncodeASNRangeTests(unittest.TestCase):
    def test_min_and_max_encode(self):
        self.assertTrue(EncodeASN(ASN_MIN))
        self.assertTrue(EncodeASN(ASN_MAX))

    def test_leaked_asn_raises(self):
        with self.assertRaises(ValueError) as ctx:
            EncodeASN(4100000000)
        self.assertIn("4100000000", str(ctx.exception))
        self.assertIn(str(ASN_MAX), str(ctx.exception))

    def test_zero_asn_raises(self):
        with self.assertRaises(ValueError):
            EncodeASN(0)

    def test_parse_skips_out_of_range_asn(self):
        stdin = (
            "1.0.0.0/24 AS13335\n"
            "2.0.0.0/24 AS4100000000\n"
            "3.0.0.0/24 AS56203\n"
        )
        entries = []
        err = io.StringIO()
        old_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO(stdin)
            with redirect_stderr(err):
                Parse(entries)
        finally:
            sys.stdin = old_stdin

        asns = sorted(e.asn for e in entries)
        self.assertEqual(asns, [13335, 56203])
        self.assertIn("AS4100000000", err.getvalue())
        self.assertIn("skipped 1", err.getvalue())


if __name__ == "__main__":
    unittest.main()
