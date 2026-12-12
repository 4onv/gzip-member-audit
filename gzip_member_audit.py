#!/usr/bin/env python3
"""Inspect every gzip member and verify the full decoded payload."""

import argparse
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path
import sys
import zlib

CHUNK = 65536
MAX_MEMBERS = 10_000
DEFAULT_LIMIT = 256 * 1024 * 1024


def audit(source, limit=DEFAULT_LIMIT):
    """Read a binary stream and return member offsets, sizes, and payload hashes."""
    if not isinstance(limit, int) or limit < 1:
        raise ValueError('Output limit must be positive.')
    members = []
    pending = source.read(CHUNK)
    offset = total = padding = 0
    combined = hashlib.sha256()
    while pending:
        if pending[0] == 0 and members:
            if pending.strip(b'\x00'):
                raise ValueError(f'Unexpected bytes after final member at offset {offset + padding}.')
            padding += len(pending)
            pending = source.read(CHUNK)
            continue
        if padding:
            raise ValueError(f'Unexpected bytes after padding at offset {offset + padding}.')
        if len(members) == MAX_MEMBERS:
            raise ValueError('Stream exceeds 10,000 gzip members.')
        start = offset
        size = 0
        digest = hashlib.sha256()
        decoder = zlib.decompressobj(31)
        while True:
            if not pending:
                pending = source.read(CHUNK)
            if not pending:
                raise ValueError(f'Truncated gzip member at offset {start}.')
            try:
                output = decoder.decompress(pending, min(CHUNK, limit - total + 1))
            except zlib.error as exc:
                raise ValueError(f'Invalid gzip member at offset {start}: {exc}.') from exc
            remaining = decoder.unused_data if decoder.eof else decoder.unconsumed_tail
            offset += len(pending) - len(remaining)
            pending = remaining
            total += len(output)
            size += len(output)
            if total > limit:
                raise ValueError(f'Decoded stream exceeds the {limit}-byte output limit.')
            digest.update(output)
            combined.update(output)
            if decoder.eof:
                break
        members.append({'member': len(members) + 1, 'offset': start,
                        'compressed_bytes': offset - start, 'decoded_bytes': size,
                        'decoded_sha256': digest.hexdigest(), 'prefix_sha256': combined.hexdigest()})
        if not pending:
            pending = source.read(CHUNK)
    if not members:
        raise ValueError('Input contains no gzip members.')
    return {'format': 1, 'compressed_bytes': offset + padding, 'decoded_bytes': total,
            'decoded_sha256': combined.hexdigest(), 'trailing_zero_bytes': padding,
            'members': members}


def compare(report, decoded, limit=DEFAULT_LIMIT):
    digest = hashlib.sha256()
    count = 0
    while block := decoded.read(CHUNK):
        count += len(block)
        if count > limit:
            raise ValueError(f'Decoder output exceeds the {limit}-byte output limit.')
        digest.update(block)
    hashed = digest.hexdigest()
    passed = count == report['decoded_bytes'] and hashed == report['decoded_sha256']
    prefix = None
    size = 0
    for member in report['members']:
        size += member['decoded_bytes']
        if size == count and member['prefix_sha256'] == hashed:
            prefix = member['member']
    return {'passed': passed, 'candidate_bytes': count, 'candidate_sha256': hashed,
            'matching_prefix_members': prefix}


def repeated_members(report):
    """Group nonempty members by decoded bytes, independent of gzip headers."""
    groups = {}
    for row in report['members']:
        if row['decoded_bytes']:
            key = (row['decoded_bytes'], row['decoded_sha256'])
            groups.setdefault(key, []).append(row['member'])
    return [{'members': ids, 'extra_bytes': size * (len(ids) - 1)}
            for (size, _), ids in groups.items() if len(ids) > 1]


def print_text(report):
    if report.get('synthetic'):
        print('Synthetic gzip decoder comparison')
    print(f"{len(report['members'])} members | {report['decoded_bytes']} decoded bytes")
    for row in report['members']:
        print(f"  #{row['member']} offset {row['offset']}: "
              f"{row['compressed_bytes']} compressed -> {row['decoded_bytes']} decoded bytes")
    if 'repeated' in report:
        print(f"Repeated payload groups: {len(report['repeated'])}")
        for group in report['repeated']:
            print(f"  Members {group['members']} repeat {group['extra_bytes']} extra decoded bytes")
    if report['trailing_zero_bytes']:
        print(f"Trailing zero padding: {report['trailing_zero_bytes']} bytes")
    if comparison := report.get('comparison'):
        if comparison['passed']:
            print('PASS: decoded output matches the full gzip payload')
        elif comparison['matching_prefix_members'] is not None:
            print(f"FAIL: decoded output contains only the first {comparison['matching_prefix_members']} member(s)")
        else:
            print('FAIL: decoded output differs from the complete gzip payload')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    inspect = sub.add_parser('inspect')
    inspect.add_argument('file', type=Path)
    inspect.add_argument('--fail-repeated', action='store_true',
                         help='flag identical nonempty decoded member payloads')
    inspect.add_argument('--decoded', type=Path, help='compare this decompressed file with the full stream')
    inspect.add_argument('--max-output', type=int, default=DEFAULT_LIMIT)
    for command in (inspect, sub.add_parser('demo')):
        command.add_argument('--json', action='store_true')
    args = parser.parse_args()
    try:
        if args.command == 'demo':
            first, second = b'synthetic-first\n', b'synthetic-second\n'
            report = {'synthetic': True, **audit(BytesIO(gzip.compress(first, mtime=0) +
                                                        gzip.compress(second, mtime=0)))}
            report['comparison'] = compare(report, BytesIO(first))
        else:
            if not args.file.is_file() or (args.decoded is not None and not args.decoded.is_file()):
                raise ValueError('Inputs must be readable regular files.')
            with args.file.open('rb') as stream:
                report = audit(stream, args.max_output)
            if args.fail_repeated:
                report['repeated'] = repeated_members(report)
            if args.decoded is not None:
                with args.decoded.open('rb') as stream:
                    report['comparison'] = compare(report, stream, args.max_output)
    except (OSError, ValueError) as exc:
        print('gzip-member-audit: ' + ''.join(c if c.isprintable() else ' ' for c in str(exc)), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_text(report)
    return 1 if args.command == 'inspect' and (
        report.get('repeated') or not report.get('comparison', {}).get('passed', True)) else 0


if __name__ == '__main__':
    sys.exit(main())
