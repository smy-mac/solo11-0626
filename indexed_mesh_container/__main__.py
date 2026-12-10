"""Command-line interface for the v1 component."""
import argparse
from contextlib import nullcontext
from dataclasses import fields
import json
import os
import stat
import sys

from .codec import Limits, MeshError
from .extract import read_listing
from .files import execute, hard_deadline


def test_barrier():
    """Private inherited pipes, enabled explicitly by the crash tests."""
    ready, release = map(int, os.environ['IMC_TEST_BARRIER'].split(','))
    with os.fdopen(ready, 'wb', buffering=0) as notify, os.fdopen(release, 'rb', buffering=0) as gate:
        if notify.write(b'!') != 1 or gate.read(1) != b'+':
            raise MeshError('io', 'output')


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='command', required=True)
    defaults = Limits()
    for name in ('encode', 'decode', 'verify', 'block', 'extract'):
        sub = commands.add_parser(name)
        sub.add_argument('input')
        if name != 'verify':
            sub.add_argument('--output', required=True)
        if name == 'block':
            sub.add_argument('--kind', choices=('vertex', 'face'), required=True)
            sub.add_argument('--number', type=int, required=True)
        if name == 'extract':
            sub.add_argument('--list', required=True,
                             help='ordered zero-based face numbers, u32 little-endian each')
        for limit in fields(Limits):
            sub.add_argument('--limit-' + limit.name, dest=limit.name, default=getattr(defaults, limit.name),
                             type=float if limit.name == 'seconds' else int)
    args = parser.parse_args()
    role = 'raw' if args.command == 'encode' else 'frame'
    try:
        try:
            limits = Limits(**{field.name: getattr(args, field.name) for field in fields(Limits)})
        except ValueError as exc:
            raise MeshError('limit', role) from exc
        with hard_deadline(limits.seconds, role) as deadline:
            if args.input == '-' and args.command not in ('block', 'extract'):
                source = nullcontext(sys.stdin.buffer.raw)
            else:
                fd = os.open(args.input, os.O_RDONLY | os.O_NONBLOCK)
                source = os.fdopen(fd, 'rb', buffering=0)
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    source.close()
                    raise MeshError('input_type', role)
            with source as reader:
                try:
                    numbers, aliases = None, []
                    if args.command == 'extract':
                        numbers, listing = read_listing(args.list)
                        aliases.append(listing)
                    report = execute(args.command, reader, getattr(args, 'output', None),
                                     kind={'vertex': 1, 'face': 2}.get(getattr(args, 'kind', None)),
                                     number=getattr(args, 'number', None), numbers=numbers,
                                     aliases=aliases, limits=limits, deadline=deadline,
                                     barrier=test_barrier if 'IMC_TEST_BARRIER' in os.environ else None)
                except OSError as exc:
                    raise MeshError('io', 'output' if args.command != 'verify' else role) from exc
            print(json.dumps(report), flush=True)
    except (OSError, MeshError) as exc:
        if not isinstance(exc, MeshError):
            exc = MeshError('io', role)
        print(json.dumps(dict(category=exc.category, role=exc.role, offset=exc.offset)), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
