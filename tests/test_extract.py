import hashlib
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

from indexed_mesh_container import Limits, MeshError
from indexed_mesh_container.extract import MAX_LIST, extract, parse_listing, read_listing
from indexed_mesh_container.files import execute
import reference as ref

LISTING = (1536, 127, 128, 32, 31, 0, 1536)
CLI = [sys.executable or shutil.which("python3") or os.readlink("/proc/self/exe"),
       '-B', '-m', 'indexed_mesh_container']


def extracted(model, listing):
    """Independent expectation: faces in listing order, vertices ascending."""
    vertices, faces = model
    selected = [faces[number] for number in listing]
    used = sorted({vertex for face in selected for vertex in face})
    mapping = {vertex: new for new, vertex in enumerate(used)}
    return ([vertices[vertex] for vertex in used],
            [tuple(mapping[vertex] for vertex in face) for face in selected])


def blocks_of(frame):
    start, size = struct.unpack_from('<QI', frame, len(frame) - 76)
    blocks = {}
    for index in range(struct.unpack_from('<I', frame, start)[0]):
        kind, number, position, span = struct.unpack_from('<BIQI', frame, start + 4 + 17 * index)
        blocks[(kind, number)] = position, span
    return blocks, start, size


def expected_regions(frame, model, listing):
    blocks, start, size = blocks_of(frame)
    regions = {(0, 14), (len(frame) - 80, len(frame)), (start, start + size)}
    needed = {(2, number // 128) for number in listing}
    for number in listing:
        needed.update((1, vertex // 128) for vertex in model[1][number])
    for key, (position, span) in blocks.items():
        if key in needed:
            regions.add((position, position + span))
    return regions


def corrupt(frame, position):
    return frame[:position] + bytes([frame[position] ^ 1]) + frame[position + 1:]


def reseal(frame):
    _, start, size = blocks_of(frame)
    return ref.seal(frame[:start], frame[start:start + size])


def run_extract(frame, numbers, target_bytes=None, **kwargs):
    folder = tempfile.TemporaryDirectory()
    root = Path(folder.name)
    source = root / 'src.imc'
    source.write_bytes(frame)
    target = root / 'out.imc'
    if target_bytes is not None:
        target.write_bytes(target_bytes)
    try:
        with source.open('rb', buffering=0) as stream:
            report = execute('extract', stream, target, numbers=numbers, **kwargs)
    except BaseException:
        folder.cleanup()
        raise
    return folder, report, target


class ListingTests(unittest.TestCase):
    def test_parse_listing(self):
        self.assertEqual(parse_listing(b''), [])
        self.assertEqual(parse_listing(struct.pack('<3I', 5, 0, 2**31 - 1)), [5, 0, 2**31 - 1])
        for data, category, offset in (
            (b'\0', 'list_size', None),
            (struct.pack('<I', 0) * (MAX_LIST + 1), 'list_size', None),
            (struct.pack('<I', 2**31), 'list_range', 0),
            (struct.pack('<I', 0xFFFFFFFF), 'list_range', 0),
            (struct.pack('<2I', 7, 2**31), 'list_range', 4),
        ):
            with self.assertRaises(MeshError) as caught:
                parse_listing(data)
            self.assertEqual((caught.exception.category, caught.exception.role, caught.exception.offset),
                             (category, 'list', offset))

    def test_read_listing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'list'
            path.write_bytes(struct.pack('<2I', 3, 1))
            numbers, info = read_listing(path)
            self.assertEqual(numbers, [3, 1])
            self.assertTrue(info.st_ino)
            with self.assertRaises(MeshError) as caught:
                read_listing(folder)
            self.assertEqual((caught.exception.category, caught.exception.role),
                             ('input_type', 'list'))
            with self.assertRaises(MeshError) as caught:
                read_listing(Path(folder) / 'missing')
            self.assertEqual((caught.exception.category, caught.exception.role), ('io', 'list'))

    def test_listing_against_source(self):
        model = ([((n, 0, 0), None) for n in range(3)], [(0, 1, 2)])
        frame = ref.frame(model)
        for numbers, category in (([1], 'list_range'), ([2**31 - 1], 'list_range'),):
            with self.assertRaises(MeshError) as caught:
                run_extract(frame, numbers)
            self.assertEqual((caught.exception.category, caught.exception.role),
                             (category, 'list'))
        with self.assertRaises(MeshError) as caught:
            run_extract(frame, [0] * (MAX_LIST + 1))
        self.assertEqual(caught.exception.category, 'list_size')

    def test_max_listing(self):
        model = ([((n, 0, 0), None) for n in range(3)], [(0, 1, 2)])
        folder, report, target = run_extract(ref.frame(model), [0] * MAX_LIST)
        with folder:
            expected = (model[0], [(0, 1, 2)] * MAX_LIST)
            product = target.read_bytes()
            self.assertEqual(product, ref.frame(expected))
            self.assertEqual(ref.interpret(product), expected)
            self.assertEqual(report['faces'], MAX_LIST)


class ProductTests(unittest.TestCase):
    def test_workload_products_and_accounting(self):
        for worker in range(2):
            for index in range(6):
                model = ref.workload(worker, index)
                frame = ref.frame(model)
                folder, report, target = run_extract(frame, LISTING)
                with folder:
                    expected = extracted(model, LISTING)
                    product = target.read_bytes()
                    self.assertEqual(product, ref.frame(expected))
                    self.assertEqual(ref.interpret(product), expected)
                    regions = expected_regions(frame, model, LISTING)
                    self.assertEqual(set(map(tuple, report['source_intervals'])), regions)
                    self.assertEqual(report['source_bytes'],
                                     sum(stop - start for start, stop in regions))
                    self.assertLessEqual(report['staging_peak'], Limits().staging)

    def test_empty_listing(self):
        folder, report, target = run_extract(ref.frame(ref.workload(0, 0)), [])
        with folder:
            self.assertEqual(target.read_bytes(), ref.frame(([], [])))
            self.assertEqual((report['vertices'], report['faces']), (0, 0))

    def test_repeatable_bytes(self):
        frame = ref.frame(ref.workload(1, 2))
        first, _, target_one = run_extract(frame, LISTING)
        with first:
            second, _, target_two = run_extract(frame, LISTING)
            with second:
                self.assertEqual(target_one.read_bytes(), target_two.read_bytes())

    def test_vertex_identity_sharing_and_attributes(self):
        point = (7, -3, 42)
        model = ([(point, b'\x00\xff'), (point, b'\x00\xff'), (point, None), (point, b'')],
                 [(0, 1, 2), (2, 1, 0), (3, 3, 0)])
        folder, report, target = run_extract(ref.frame(model), [0, 1, 2, 0])
        with folder:
            points, faces = ref.interpret(target.read_bytes())
            self.assertEqual([p for p, _ in points], [point] * 4)
            self.assertEqual([a for _, a in points], [b'\x00\xff', b'\x00\xff', None, b''])
            self.assertEqual(faces, [(0, 1, 2), (2, 1, 0), (3, 3, 0), (0, 1, 2)])
            self.assertEqual(report['vertices'], 4)


class CorruptionTests(unittest.TestCase):
    model = ([((n, -n, n * 3), None) for n in range(300)],
             [(n, (n + 1) % 300, (n + 2) % 300) for n in range(300)])
    listing = [0, 1]
    frame = ref.frame(model)
    blocks, _, _ = blocks_of(frame)
    needed = {(2, 0), (1, 0)}
    unrelated = set(blocks) - needed

    def clean_product(self):
        folder, report, target = run_extract(self.frame, self.listing)
        with folder:
            return target.read_bytes(), report

    def attempt(self, frame):
        return run_extract(frame, self.listing, target_bytes=b'old output')

    def test_unrelated_blocks_and_wire_digest(self):
        clean, report = self.clean_product()
        positions = [self.blocks[key][0] + 11 for key in sorted(self.unrelated)]
        positions += [len(self.frame) - 1, len(self.frame) - 32]  # wire digest only
        for position in positions:
            folder, again, target = self.attempt(corrupt(self.frame, position))
            with folder:
                self.assertEqual(target.read_bytes(), clean)
                self.assertEqual(again['source_bytes'], report['source_bytes'])

    def test_needed_blocks_and_index(self):
        clean, _ = self.clean_product()
        cases = []
        for key in sorted(self.needed):
            position, span = self.blocks[key]
            cases += [(corrupt(self.frame, position + span - 1), 'crc'),
                      (corrupt(self.frame, position + 5), 'block')]
        face_tag = self.blocks[(2, 0)][0] + 11
        face_record = face_tag + 4 + 99 * 4 + 3   # delta byte of unselected face 100
        vertex_record = self.blocks[(1, 0)][0] + 11 + 100 * 3 + 2  # unselected vertex 100
        cases += [(corrupt(self.frame, face_tag), 'restart'),
                  (corrupt(self.frame, face_record), 'crc'),
                  (corrupt(self.frame, vertex_record), 'crc')]
        start, size = struct.unpack_from('<QI', self.frame, len(self.frame) - 76)
        cases.append((corrupt(self.frame, len(self.frame) - 80 + 20), 'directory_digest'))
        cases.append((corrupt(self.frame, len(self.frame) - 80), 'magic'))
        for key in sorted(self.blocks):
            entry = start + 4 + 17 * sorted(self.blocks).index(key)
            cases.append((reseal(corrupt(self.frame, entry + 13), ), 'directory'))
            cases.append((reseal(corrupt(self.frame, entry + 5)), 'directory'))
        for data, category in cases:
            with self.assertRaises(MeshError) as caught:
                self.attempt(data)
            self.assertEqual((caught.exception.category, caught.exception.role),
                             (category, 'frame'))

    def test_failed_publication_preserves_target(self):
        position = self.blocks[(2, 0)][0] + 11
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, target = root / 'src.imc', root / 'out.imc'
            source.write_bytes(corrupt(self.frame, position))
            target.write_bytes(b'old output')
            with source.open('rb', buffering=0) as stream, self.assertRaises(MeshError):
                execute('extract', stream, target, numbers=self.listing)
            self.assertEqual(target.read_bytes(), b'old output')
            target.unlink()
            with source.open('rb', buffering=0) as stream, self.assertRaises(MeshError):
                execute('extract', stream, target, numbers=self.listing)
            self.assertFalse(target.exists())
            self.assertEqual(list(root.glob('*.tmp')), [])

    def test_staging_budget(self):
        with self.assertRaises(MeshError) as caught:
            run_extract(self.frame, self.listing, limits=Limits(staging=100))
        self.assertEqual(caught.exception.category, 'budget')


class CliTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.model = ref.workload(1, 4)
        self.source = self.root / 'model.imc'
        self.source.write_bytes(ref.frame(self.model))
        self.listing = self.root / 'faces.bin'
        self.listing.write_bytes(struct.pack(f'<{len(LISTING)}I', *LISTING))
        self.target = self.root / 'subset.imc'

    def tearDown(self):
        self.folder.cleanup()

    def run_cli(self, *args):
        return subprocess.run(CLI + list(args), capture_output=True, timeout=30)

    def extract(self):
        return self.run_cli('extract', str(self.source), '--list', str(self.listing),
                            '--output', str(self.target))

    def test_roundtrip_through_existing_commands(self):
        result = self.extract()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['scope'], 'extract')
        expected = extracted(self.model, LISTING)
        product = self.target.read_bytes()
        self.assertEqual(product, ref.frame(expected))
        rerun = self.extract()
        self.assertEqual(rerun.returncode, 0, rerun.stderr)
        self.assertEqual(self.target.read_bytes(), product)
        verify = self.run_cli('verify', str(self.target))
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertEqual(json.loads(verify.stdout)['scope'], 'full')
        restored = self.root / 'restored.imr'
        decode = self.run_cli('decode', str(self.target), '--output', str(restored))
        self.assertEqual(decode.returncode, 0, decode.stderr)
        self.assertEqual(restored.read_bytes(), ref.raw(expected))
        points, faces = ref.records(expected)
        face_block = self.root / 'faces.out'
        block = self.run_cli('block', str(self.target), '--kind', 'face', '--number', '0',
                             '--output', str(face_block))
        self.assertEqual(block.returncode, 0, block.stderr)
        self.assertEqual(face_block.read_bytes(), b''.join(faces))
        indices = {struct.unpack_from('<III', face_block.read_bytes(), offset)[axis]
                   for offset in range(0, len(face_block.read_bytes()), 12) for axis in range(3)}
        self.assertTrue(indices)
        self.assertLess(max(indices), len(points))
        vertex_block = self.root / 'vertices.out'
        block = self.run_cli('block', str(self.target), '--kind', 'vertex', '--number', '0',
                             '--output', str(vertex_block))
        self.assertEqual(block.returncode, 0, block.stderr)
        self.assertEqual(vertex_block.read_bytes(), b''.join(points))

    def test_error_roles(self):
        bad_listing = self.root / 'bad.bin'
        bad_listing.write_bytes(b'\0\0\0')
        result = self.run_cli('extract', str(self.source), '--list', str(bad_listing),
                              '--output', str(self.target))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr)['role'], 'list')
        self.assertEqual(json.loads(result.stderr)['category'], 'list_size')
        bad_listing.write_bytes(struct.pack('<I', 2**31))
        result = self.run_cli('extract', str(self.source), '--list', str(bad_listing),
                              '--output', str(self.target))
        self.assertEqual(json.loads(result.stderr)['category'], 'list_range')
        self.assertFalse(self.target.exists())
        position, span = blocks_of(self.source.read_bytes())[0][(2, 12)]
        self.source.write_bytes(corrupt(self.source.read_bytes(), position + span - 1))
        result = self.extract()
        self.assertEqual(result.returncode, 1)
        failure = json.loads(result.stderr)
        self.assertEqual((failure['category'], failure['role']), ('crc', 'frame'))
        self.assertIsInstance(failure['offset'], int)
        self.assertFalse(self.target.exists())

    def test_kill_recover_and_contend(self):
        for preserved in (b'old output', None):
            if preserved is None:
                self.target.unlink(missing_ok=True)
            else:
                self.target.write_bytes(preserved)
            command = CLI + ['extract', str(self.source), '--list', str(self.listing),
                             '--output', str(self.target)]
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
                    proc.communicate(timeout=5)
                    if preserved is None:
                        self.assertFalse(self.target.exists())
                    else:
                        self.assertEqual(self.target.read_bytes(), preserved)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.communicate(timeout=5)
            finally:
                for fd in (receive, ready, release, send):
                    os.close(fd)
            resumed = subprocess.run(command, capture_output=True, timeout=5)
            self.assertEqual((resumed.returncode, resumed.stderr), (0, b''))
            expected = extracted(self.model, LISTING)
            self.assertEqual(self.target.read_bytes(), ref.frame(expected))
            self.assertEqual(list(self.root.glob('*.tmp')), [])

    def test_reject_target_alias(self):
        alias = self.root / 'alias'
        for other in (self.source, self.listing):
            os.link(other, alias)
            result = self.run_cli('extract', str(self.source), '--list', str(self.listing),
                                  '--output', str(alias))
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stderr)['category'], 'same_file')
            alias.unlink()
        os.symlink(self.source, alias)
        result = self.run_cli('extract', str(self.source), '--list', str(self.listing),
                              '--output', str(alias))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr)['category'], 'target')


if __name__ == '__main__':
    unittest.main()
