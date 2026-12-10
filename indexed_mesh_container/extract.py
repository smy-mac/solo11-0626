"""Extract selected faces into a standalone IMC1 v1 container.

Only the fixed head, fixed tail, complete directory and the blocks holding
the selected faces or their referenced vertices are read from the source;
every returned source byte is accounted by logical offset.  The product is
a canonical v1 container: faces in listing order (duplicates kept), vertex
records preserved verbatim in ascending source-number order, numbering
dense from zero.
"""
import hashlib
import os
import stat
import struct
import zlib

from .codec import (BLOCK, CHUNK, END, ENTRY, FACE, HEAD, RAW, TAIL, U32, VERT,
                    Limits, MeshError, Operation, Result, bounds, leb, zig)
from .stream import check_entry, check_tail, frame_plan

MAX_LIST = 1 << 16


def parse_listing(data):
    """Validate an ordered zero-based face-number listing (u32 LE entries)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise MeshError('list_type', 'list')
    if len(data) > MAX_LIST * U32.size or len(data) % U32.size:
        raise MeshError('list_size', 'list')
    numbers = []
    for offset in range(0, len(data), U32.size):
        number = U32.unpack_from(data, offset)[0]
        if number >= 1 << 31:
            raise MeshError('list_range', 'list', offset)
        numbers.append(number)
    return numbers


def read_listing(path):
    """Read and validate a listing file; return (numbers, stat) for aliasing."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as exc:
        raise MeshError('io', 'list') from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise MeshError('input_type', 'list')
        data = bytearray()
        with os.fdopen(fd, 'rb', buffering=0) as stream:
            fd = None
            while len(data) <= MAX_LIST * U32.size:
                piece = stream.read(min(64 << 10, MAX_LIST * U32.size + 1 - len(data)))
                if not piece:
                    break
                data += piece
    except OSError as exc:
        raise MeshError('io', 'list') from exc
    finally:
        if fd is not None:
            os.close(fd)
    return parse_listing(bytes(data)), info


class Meter:
    """Charge private staging as peak simultaneous logical bytes."""

    def __init__(self, op):
        self.op = op
        self.current = 0
        self.peak = 0

    def acquire(self, size):
        self.current += size
        self.peak = max(self.peak, self.current)
        self.op.check(self.peak <= self.op.limits.staging, 'budget')

    def release(self, size):
        self.current -= size


def extract(reader, numbers, store, limits=Limits(), *, deadline=None):
    """Build the standalone container from the needed source blocks only.

    ``reader`` is a seekable binary stream over a stable source, ``numbers``
    the ordered face list and ``store`` the staging writer.  Returns
    ``(report, expected)``: the summary report with the source byte and
    interval accounting, and the recovered-raw result the staged product
    must decode to before it may be published.
    """
    op = Operation(limits, 'frame', deadline)
    meter = Meter(Operation(limits, 'output', op.deadline))
    if len(numbers) > MAX_LIST:
        raise MeshError('list_size', 'list')
    returned = 0
    read_total = 0
    intervals = []

    def read_at(position, size):
        nonlocal returned, read_total
        op.check(read_total + size <= limits.frame, 'budget', position)
        op.tick(position)
        reader.seek(position)
        data = bytearray()
        while len(data) < size:
            op.tick(position + len(data))
            wanted = min(limits.io, size - len(data))
            try:
                piece = reader.read(wanted)
            except OSError as exc:
                raise MeshError('io', 'frame', position + len(data)) from exc
            op.check(isinstance(piece, (bytes, bytearray)) and len(piece) <= wanted,
                     'io', position + len(data))
            op.check(bool(piece), 'truncated', position + len(data))
            data.extend(piece)
        read_total += size
        returned += size
        intervals.append((position, position + size))
        return bytes(data)

    op.tick(0)
    reader.seek(0, 2)
    end = reader.tell()
    op.check(end >= HEAD.size, 'truncated', end)
    header = read_at(0, HEAD.size)
    plan = frame_plan(op, header)
    op.check(end >= HEAD.size + END, 'truncated', end)
    tail = read_at(end - END, END)
    magic, start, size = TAIL.unpack_from(tail)
    op.check(magic == b'IMCE', 'magic', end - END)
    op.check(size == 4 + ENTRY.size * len(plan), 'directory', end - END + 12)
    op.check(HEAD.size <= start and start + size == end - END, 'directory', end - END + 4)
    directory = read_at(start, size)
    check_tail(op, header, directory, tail, start, end - END)
    op.check(U32.unpack_from(directory)[0] == len(plan), 'directory', start)
    position = HEAD.size
    spans = {}
    for index, expected in enumerate(plan):
        op.tick()
        relative = 4 + ENTRY.size * index
        entry = ENTRY.unpack_from(directory, relative)
        span = entry[3]
        check_entry(op, entry, (*expected[:2], position, span), start + relative)
        low, high = bounds(expected[0], expected[2], limits)
        op.check(low + 15 <= span <= high + 15 and position + span <= start,
                 'directory', start + relative + 13)
        spans[expected[:2]] = position, span, expected[2]
        position += span
    op.check(position == start, 'directory', start)
    for order, number in enumerate(numbers):
        if not isinstance(number, int) or not 0 <= number < op.faces:
            raise MeshError('list_range', 'list', order * U32.size)

    def load(kind, key):
        """Read and fully validate one needed block; release its staging."""
        position, span, count = spans[(kind, key)]
        data = read_at(position, span)
        meter.acquire(span)
        try:
            length = op.block_header(data[:BLOCK.size], (kind, key, count), position)
            op.check(length + 15 == span, 'directory', position + 7)
            return op.decode_block(data[:BLOCK.size], data[BLOCK.size:span - 4],
                                   data[span - 4:], (kind, key, count), position)
        finally:
            meter.release(span)

    buckets = {}
    for order, number in enumerate(numbers):
        buckets.setdefault(number // CHUNK, []).append((order, number % CHUNK))
    selected = [None] * len(numbers)
    referenced = set()
    for key in sorted(buckets):
        raw = load(2, key)
        records = [FACE.unpack_from(raw, offset)
                   for offset in range(0, len(raw), FACE.size)]
        for order, slot in buckets[key]:
            face = records[slot]
            selected[order] = face
            referenced.update(face)
    meter.acquire(len(selected) * FACE.size)

    position = 0
    digest = hashlib.sha256()
    wire = hashlib.sha256()

    def emit(data):
        nonlocal position
        meter.acquire(len(data))
        store(data)
        digest.update(data)
        wire.update(data)
        position += len(data)

    entries = bytearray()
    head = HEAD.pack(b'IMC1', 1, 0, len(referenced), len(selected))
    emit(head)
    recovered = hashlib.sha256()
    recovered_size = 0

    def recover(raw):
        nonlocal recovered_size
        recovered.update(raw)
        recovered_size += len(raw)

    recover(RAW.pack(b'IMR1', len(referenced), len(selected)))
    mapping = {}
    batch = []
    vertex_blocks = 0

    def flush_vertices():
        nonlocal vertex_blocks
        if not batch:
            return
        payload, raw, attrs = bytearray(), bytearray(), bytearray()
        previous = [0, 0, 0]
        for index, record in enumerate(batch):
            x, y, z, size = struct.unpack_from('<iiiH', record)
            for axis, value in enumerate((x, y, z)):
                payload += leb(zig(value - previous[axis]))
            previous = [x, y, z]
            raw += record
            if size != 65535:
                attrs += b'\x11' + leb(index) + record[12:14] + record[VERT.size:]
        payload += U32.pack(5 + len(attrs) if attrs else 0)
        if attrs:
            payload += b'\x10' + U32.pack(len(attrs)) + attrs
        block = BLOCK.pack(1, vertex_blocks, len(batch), len(payload))
        crc = zlib.crc32(raw, zlib.crc32(payload, zlib.crc32(block)))
        entries.extend(ENTRY.pack(1, vertex_blocks, position, BLOCK.size + len(payload) + 4))
        emit(block + payload + U32.pack(crc))
        recover(raw)
        vertex_blocks += 1
        for record in batch:
            meter.release(len(record))
        batch.clear()

    for key in sorted({number // CHUNK for number in referenced}):
        raw = load(1, key)
        base, index, offset = key * CHUNK, 0, 0
        while offset < len(raw):
            size = struct.unpack_from('<H', raw, offset + 12)[0]
            record = raw[offset:offset + VERT.size + (0 if size == 65535 else size)]
            if base + index in referenced:
                mapping[base + index] = len(mapping)
                meter.acquire(len(record))
                batch.append(record)
                if len(batch) == CHUNK:
                    flush_vertices()
            offset += len(record)
            index += 1
        op.check(index == spans[(1, key)][2], 'structure')
    flush_vertices()
    op.check(len(mapping) == len(referenced), 'structure')

    for first in range(0, len(selected), CHUNK):
        chunk = [tuple(mapping[number] for number in face)
                 for face in selected[first:first + CHUNK]]
        payload, raw = bytearray(), bytearray()
        previous = [0, 0, 0]
        for index, face in enumerate(chunk):
            restart = index % 32 == 0
            payload.append(32 if restart else 33)
            for axis, value in enumerate(face):
                payload += leb(value if restart else zig(value - previous[axis]))
            previous = list(face)
            raw += FACE.pack(*face)
        block = BLOCK.pack(2, first // CHUNK, len(chunk), len(payload))
        crc = zlib.crc32(raw, zlib.crc32(payload, zlib.crc32(block)))
        entries.extend(ENTRY.pack(2, first // CHUNK, position, BLOCK.size + len(payload) + 4))
        emit(block + payload + U32.pack(crc))
        recover(raw)
    meter.release(len(selected) * FACE.size)

    directory = U32.pack(len(entries) // ENTRY.size) + bytes(entries)
    prefix = TAIL.pack(b'IMCE', position, len(directory))
    emit(directory)
    emit(prefix)
    emit(hashlib.sha256(head + directory + prefix).digest())
    emit(wire.digest())
    report = dict(scope='extract', vertices=len(mapping), faces=len(selected),
                  size=position, sha256=digest.hexdigest(), source_bytes=returned,
                  source_intervals=[list(item) for item in intervals],
                  staging_peak=meter.peak)
    expected = Result(len(mapping), len(selected), recovered_size, recovered.hexdigest())
    return report, expected
