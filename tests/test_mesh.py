import hashlib
import io
import json
import os
from pathlib import Path
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import unittest

from indexed_mesh_container import Decoder, Encoder, Limits, MeshError, drive, read_block
import reference as ref

GOLD = bytes.fromhex('494d433101000100000001000000010000000001001000000000000009000000'
                     '10040000001100000043ef7006020000000001000400000020000000d5909889'
                     '0200000001000000000e000000000000001f00000002000000002d0000000000'
                     '000013000000494d4345400000000000000026000000f7b3755220aca6e579a'
                     '724d6ad19231fdccc9bcce78434bf7b06e319533509bf3aa611369532cfc3a4'
                     'c3497573dc4c273dd9ec28093753aff61dfda19b6268f4')
SMALL = ([((0, 0, 0), b'')], [(0, 0, 0)])
CLI = [sys.executable or shutil.which("python3") or os.readlink("/proc/self/exe"), '-B', '-m', 'indexed_mesh_container']


def encode(data, limits=Limits()):
    output = bytearray()

    def write(view):
        output.extend(view[:3])
        return min(3, len(view))

    drive(io.BytesIO(data), Encoder(write, limits))
    return bytes(output)


class ByteTests(unittest.TestCase):
    def test_golden(self):
        self.assertEqual(encode(ref.raw(SMALL)), GOLD)
        self.assertEqual(ref.interpret(GOLD), SMALL)
        model = ([((n, 0, 0), None) for n in range(6)], [(4, 2, 2), (3, 2, 5)] * 17)
        frame = encode(ref.raw(model))
        self.assertEqual(frame, ref.frame(model))
        self.assertEqual(frame[62:70], bytes.fromhex('2004020221010006'))
        self.assertEqual(frame[62 + 128:62 + 132], bytes.fromhex('20040202'))
        self.assertEqual(ref.interpret(frame), model)

    def test_full_models(self):
        for model in (([], []), ([((9, 9, 9), None)] * 2, []),
                      *[ref.workload(0, i) for i in range(3)]):
            raw = ref.raw(model)
            frame = ref.frame(model)
            self.assertEqual(encode(raw), frame)
            self.assertEqual(ref.interpret(frame), model)
            got = []
            result = drive(io.BytesIO(frame), Decoder(lambda *block: got.append(block[-1])))
            self.assertEqual(raw, raw[:12] + b''.join(got))
            self.assertEqual(result.sha256, hashlib.sha256(raw).hexdigest())

    def test_all_small_cuts_and_truncations(self):
        for data, cls in ((GOLD, Decoder), (ref.raw(SMALL), Encoder)):
            for i in range(len(data) + 1):
                sink = io.BytesIO()
                sess = cls(sink.write if cls is Encoder else lambda *b: sink.write(b[-1]))
                sess.feed(data[:i])
                if i == len(data):
                    sess.finish()
                else:
                    with self.assertRaises(MeshError) as failure:
                        sess.finish()
                    self.assertEqual((failure.exception.category, failure.exception.offset), ('truncated', i))
                    with self.assertRaises(MeshError):
                        sess.feed(data)
                    sess.reset(sink.write if cls is Encoder else lambda *b: sink.write(b[-1]))
                    sess.feed(data[:i])
                    sess.feed(data[i:])
                    sess.finish()
        got = []
        a = Decoder(lambda *b: got.append(b[-1]), Limits(io=1))
        b = Decoder(lambda *b: None)
        for x, y in zip(GOLD, b'junk' + GOLD):
            a.feed(bytes([x]))
            if b.state == 'active':
                try:
                    b.feed(bytes([y]))
                except MeshError:
                    self.assertEqual(b.state, 'failed')
        a.finish()
        self.assertEqual(b''.join(got), ref.raw(SMALL)[12:])

    def test_malformed_and_limits(self):
        raw_v, raw_f = ref.records(SMALL)
        wrap = lambda p: ref.envelope(1, 0, [(1, 0, 1, p, raw_v[0])])
        group = lambda d: b'\x10' + struct.pack('<I', len(d)) + d
        extension = lambda d: b'\0'*3 + struct.pack('<I', len(d)) + d
        item = b'\x11\x00\x00\x00'
        rows = [
            (b'XX' + GOLD[2:], 'magic', 0),
            (GOLD + b'x', 'trailing', len(GOLD)),
            (GOLD[:41] + bytes([GOLD[41] ^ 1]) + GOLD[42:], 'crc', 41),
            (wrap(b'\x80\x00' + b'\0'*6), 'varint', 25),
            (wrap(ref.integer(1 << 32) + b'\0'*6), 'range', 25),
            (wrap(extension(group(b'\x10\xff\x00\x00\x00' + item))), 'extension', 38),
            (wrap(extension(group(item + item))), 'extension', 42),
        ]
        blocks = [(1, 0, 1, GOLD[25:41], raw_v[0])]
        rows += [(ref.envelope(1, 1, blocks + [(2, 0, 1, b'\x21\0\0\0', raw_f[0])]), 'restart', 56),
                 (ref.envelope(1, 1, blocks + [(2, 0, 1, b'\x20\x01\0\0', raw_f[0])]), 'range', 57)]
        bad_dir = bytearray(GOLD[64:102])
        bad_dir[9] ^= 1
        rows.append((ref.seal(GOLD[:64], bad_dir), 'directory', 73))
        for data, category, offset in rows:
            for step in (1, 7, len(data)):
                got = []
                sess = Decoder(lambda *b: got.append(b[0]))
                with self.assertRaises(MeshError) as caught:
                    for i in range(0, len(data), step):
                        sess.feed(data[i:i + step])
                    sess.finish()
                self.assertEqual((caught.exception.category, caught.exception.offset), (category, offset))
                if category not in ('directory', 'trailing'):
                    self.assertNotIn(2 if offset >= 56 else 1, got)
        self.assertEqual(drive(io.BytesIO(wrap(extension(group(group(item))))),
                               Decoder(lambda *_: None)).size, 26)
        for limits in (Limits(raw=25), Limits(nodes=1), Limits(depth=0), Limits(payload=7),
                       Limits(blocks=1), Limits(frame=100)):
            with self.assertRaisesRegex(MeshError, 'budget'):
                drive(io.BytesIO(GOLD), Decoder(lambda *_: None, limits))
        model = ([((0, 0, 0), b'123')], [])
        with self.assertRaisesRegex(MeshError, 'budget'):
            drive(io.BytesIO(ref.frame(model)), Decoder(lambda *_: None, Limits(raw=28)))
        for callback in (lambda _: 0, lambda _: None):
            sess = Encoder(callback)
            with self.assertRaisesRegex(MeshError, 'io'):
                sess.feed(ref.raw(SMALL))
            self.assertEqual(sess.state, 'failed')
        sess = Decoder(lambda *_: sess.reset())
        with self.assertRaisesRegex(MeshError, 'reentry'):
            sess.feed(GOLD)
        self.assertEqual(sess.state, 'failed')

    def test_rehashed_bounds_and_deadlines(self):
        records = ref.records(SMALL)[0]
        coords = b'\0' * 3
        extension = b'\x11\x00\x00\x00'
        for _ in range(5):
            extension = b'\x10' + struct.pack('<I', len(extension)) + extension
        payload = coords + struct.pack('<I', len(extension)) + extension
        for data, category in (
            (ref.envelope(1, 0, [(1, 0, 1, payload, records[0])]), 'budget'),
            (ref.envelope(1, 0, [(1, 0, 1, ref.integer(1 << 33) + b'\0'*6, records[0])]), 'range'),
            (GOLD[:-1] + bytes([GOLD[-1] ^ 1]), 'wire_digest'),
            (GOLD[:-33] + bytes([GOLD[-33] ^ 1]) + GOLD[-32:], 'directory_digest'),
        ):
            with self.assertRaisesRegex(MeshError, category):
                drive(io.BytesIO(data), Decoder(lambda *_: None))
        invalid = ref.raw((SMALL[0], [(1, 0, 0)]))
        for data, category in ((invalid, 'range'), (b'FAIL' + invalid[4:], 'magic'),
                               (ref.raw(SMALL) + b'x', 'trailing')):
            with self.assertRaisesRegex(MeshError, category):
                encode(data)
        decoder = Decoder(lambda *_: None, deadline=0)
        with self.assertRaisesRegex(MeshError, 'deadline'):
            decoder.feed(GOLD)
        self.assertEqual(decoder.state, 'failed')
        decoder.reset(lambda *_: None)
        decoder.feed(GOLD)
        self.assertEqual(decoder.finish().vertices, 1)

    def test_local_read_intervals(self):
        class Traced(io.BytesIO):
            def read(self, size):
                start = self.tell()
                data = super().read(size)
                intervals.append((start, self.tell()))
                return data

        intervals = []
        data = bytearray(GOLD)
        data[61] ^= 1
        self.assertEqual(read_block(Traced(data), 1, 0), (ref.raw(SMALL)[12:26], 1))
        self.assertTrue(all(end <= 45 or start >= 64 for start, end in intervals))
        with self.assertRaises(MeshError):
            drive(io.BytesIO(data), Decoder(lambda *_: None))
        directory = bytearray(GOLD[64:102])
        directory[9] ^= 1
        with self.assertRaisesRegex(MeshError, 'directory'):
            read_block(io.BytesIO(ref.seal(GOLD[:64], directory)), 1, 0)


class FileTests(unittest.TestCase):
    def test_pipe_short_reads_and_stalled_eof(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / 'out'
            with subprocess.Popen(CLI + ['decode', '-', '--output', str(target)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as proc:
                for byte in GOLD:
                    proc.stdin.write(bytes([byte]))
                    if byte == GOLD[0]:
                        select.select([], [], [], .01)
                stdout, stderr = proc.communicate(timeout=5)
                self.assertEqual((proc.returncode, stderr), (0, b''))
                self.assertEqual(json.loads(stdout)['scope'], 'full')
                self.assertEqual(target.read_bytes(), ref.raw(SMALL))
            with subprocess.Popen(CLI + ['decode', '-', '--output', str(target), '--limit-seconds', '.2'],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                proc.stdin.write(GOLD)
                proc.stdin.flush()
                self.assertEqual(proc.wait(timeout=5), 1)
                self.assertEqual(json.load(proc.stderr)['category'], 'deadline')
                self.assertEqual(target.read_bytes(), ref.raw(SMALL))

    def test_kill_recover_and_contend(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            raw, frame, output = [root / name for name in ('raw', 'frame', 'out')]
            raw.write_bytes(ref.raw(SMALL))
            frame.write_bytes(GOLD)
            for args, expected in ((['encode', str(raw)], GOLD), (['decode', str(frame)], raw.read_bytes()),
                                   (['block', str(frame), '--kind', 'face', '--number', '0'], b'\0'*12)):
                command = CLI + args + ['--output', str(output)]
                output.write_bytes(b'old output')
                receive, ready = os.pipe()
                release, send = os.pipe()
                try:
                    proc = subprocess.Popen(command, pass_fds=(ready, release),
                                            env=dict(os.environ, IMC_TEST_BARRIER=f'{ready},{release}'),
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    try:
                        self.assertTrue(select.select([receive], [], [], 5)[0])
                        self.assertEqual(os.read(receive, 1), b'!')
                        contender = subprocess.run(command, capture_output=True, timeout=5)
                        self.assertEqual(contender.returncode, 1)
                        self.assertEqual(json.loads(contender.stderr)['category'], 'busy')
                        os.kill(proc.pid, signal.SIGKILL)
                        stdout, stderr = proc.communicate(timeout=5)
                        self.assertEqual((proc.returncode, stdout, stderr), (-signal.SIGKILL, b'', b''))
                        self.assertEqual(output.read_bytes(), b'old output')
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                        proc.communicate(timeout=5)
                finally:
                    for fd in (receive, ready, release, send):
                        os.close(fd)
                resumed = subprocess.run(command, capture_output=True, timeout=5)
                self.assertEqual((resumed.returncode, resumed.stderr), (0, b''))
                self.assertEqual(output.read_bytes(), expected)
                self.assertEqual(list(root.glob('*.tmp')), [])
                print(f'{args[0]}: SIGKILL status {proc.returncode}, old output preserved, restart verified', flush=True)

    def test_reject_target_alias(self):
        with tempfile.TemporaryDirectory() as folder:
            source, alias = Path(folder) / 'in', Path(folder) / 'alias'
            source.write_bytes(ref.raw(SMALL))
            for link, category in ((os.link, 'same_file'), (os.symlink, 'target')):
                link(source, alias)
                result = subprocess.run(CLI + ['encode', str(source), '--output', str(alias)],
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stderr)['category'], category)
                alias.unlink()
