import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zlib

from gzip_member_audit import audit, compare, CHUNK

SCRIPT = Path(__file__).resolve().parents[1] / 'gzip_member_audit.py'


class GzipTests(unittest.TestCase):
    def test_member_offsets_and_digests_match_complete_output(self):
        parts = [b'a' * (CHUNK * 3), b'', b'hello world\n']
        encoded = [gzip.compress(part, mtime=0) for part in parts]
        payload = b''.join(encoded)
        report = audit(BytesIO(payload), sum(map(len, parts)))
        decoded = gzip.decompress(payload)
        self.assertEqual(decoded, b''.join(parts))
        self.assertEqual(report['decoded_sha256'], hashlib.sha256(decoded).hexdigest())
        self.assertEqual([m['compressed_bytes'] for m in report['members']], list(map(len, encoded)))
        self.assertEqual([m['offset'] for m in report['members']], [0, len(encoded[0]), len(encoded[0]) + len(encoded[1])])
        self.assertTrue(compare(report, BytesIO(decoded))['passed'])

    def test_handles_short_input_reads(self):
        class ShortRead(BytesIO):
            def read(self, n):
                return super().read(min(n, 3))
        members = gzip.compress(b'a') + gzip.compress(b'b')
        self.assertEqual(audit(ShortRead(members)), audit(BytesIO(members)))

    def test_detects_partial_decoder_with_real_single_member_interface(self):
        payload = gzip.compress(b'alpha') + gzip.compress(b'beta')
        first_only = zlib.decompress(payload, 31)
        result = compare(audit(BytesIO(payload)), BytesIO(first_only))
        self.assertFalse(result['passed'])
        self.assertEqual(result['matching_prefix_members'], 1)
        result = compare(audit(BytesIO(payload)), BytesIO(b'other'))
        self.assertIsNone(result['matching_prefix_members'])

    def test_reports_zero_padding_and_rejects_other_tails(self):
        payload = gzip.compress(b'unit')
        self.assertEqual(audit(BytesIO(payload + b'\x00' * (CHUNK + 5)))['trailing_zero_bytes'], CHUNK + 5)
        for suffix in (b'\x00junk', b'x', b'\x00' * (CHUNK + 5) + payload):
            with self.subTest(suffix=suffix[:8]), self.assertRaises(ValueError):
                audit(BytesIO(payload + suffix))

    def test_rejects_truncation_crc_and_limit_failures(self):
        payload = gzip.compress(b'unit')
        crc_byte = bytes([payload[-8] ^ 1])
        for raw in (b'', payload + payload[:-3], payload[:-8] + crc_byte + payload[-7:]):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                audit(BytesIO(raw))
        with self.assertRaisesRegex(ValueError, 'output limit'):
            audit(BytesIO(payload + payload), 7)
        with self.assertRaisesRegex(ValueError, 'output limit'):
            compare(audit(BytesIO(payload)), BytesIO(b'extra'), 4)

    def test_cli_exit_codes_and_demo(self):
        with tempfile.TemporaryDirectory() as tmp:
            compressed, decoded = (Path(tmp) / name for name in ('data.gz', 'decoded'))
            compressed.write_bytes(gzip.compress(b'one') + gzip.compress(b'two'))
            decoded.write_bytes(b'one')
            def cli(*args):
                return subprocess.run([sys.executable, '-I', str(SCRIPT), *map(str, args)],
                                      capture_output=True, text=True, encoding='utf-8')
            self.assertEqual(cli('inspect', compressed, '--decoded', decoded).returncode, 1)
            decoded.write_bytes(b'onetwo')
            self.assertEqual(cli('inspect', compressed, '--decoded', decoded).returncode, 0)
            self.assertEqual(cli('inspect', compressed, '--max-output', '2').returncode, 2)
            demo = cli('demo', '--json')
            self.assertEqual(demo.returncode, 0)
            self.assertTrue(json.loads(demo.stdout)['synthetic'])

class ReplayTests(unittest.TestCase):
    def test_nonadjacent_with_different_headers_and_empty(self):
        from gzip_member_audit import repeated_members
        source = BytesIO(b''.join(gzip.compress(data, mtime=i + 1)
                                  for i, data in enumerate([b'abc', b'', b'def', b'abc', b'', b'abc'])))
        self.assertEqual(repeated_members(audit(source)), [{'members': [1, 4, 6], 'extra_bytes': 6}])

    def test_repeated_gate_is_opt_in(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'runs.gz'
            path.write_bytes(gzip.compress(b'row') * 2)
            for flags, expected in [([], 0), (['--fail-repeated'], 1)]:
                result = subprocess.run([sys.executable, str(SCRIPT), 'inspect', str(path), '--json', *flags],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, expected)
                self.assertEqual('repeated' in json.loads(result.stdout), bool(flags))
