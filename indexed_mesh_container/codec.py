"""Bounded v1 byte-stream codec."""
from dataclasses import dataclass
import hashlib
import struct
import time
import zlib

RAW = struct.Struct('<4sII')
HEAD = struct.Struct('<4sBBII')
BLOCK = struct.Struct('<BIHI')
ENTRY = struct.Struct('<BIQI')
TAIL = struct.Struct('<4sQI')
U32 = struct.Struct('<I')
VERT = struct.Struct('<iiiH')
FACE = struct.Struct('<III')
END = 80
CHUNK = 128


class MeshError(Exception):
    def __init__(self, category, role, offset=None):
        self.category, self.role, self.offset = category, role, offset
        super().__init__(category, role, offset)


@dataclass(frozen=True)
class Limits:
    vertices: int = 65536
    faces: int = 65536
    blocks: int = 1024
    attribute: int = 256
    attributes: int = 8 << 20
    depth: int = 4
    nodes: int = 256
    payload: int = 48 << 10
    frame: int = 16 << 20
    raw: int = 12 << 20
    io: int = 64 << 10
    staging: int = 16 << 20
    seconds: float = 60

    def __post_init__(self):
        import dataclasses
        for field in dataclasses.fields(self):
            value = getattr(self, field.name)
            if field.name == 'seconds':
                valid = type(value) in (float, int) and 0 < value <= field.default
            else:
                valid = type(value) is int and int(field.name == 'io') <= value <= field.default
            if not valid:
                raise ValueError(field.name)


def zig(value):
    return -2 * value - 1 if value < 0 else 2 * value


def unzig(value):
    return (value >> 1) ^ -(value & 1)


def leb(value):
    result = bytearray()
    while value >= 128:
        result.append(128 | (value & 127))
        value >>= 7
    result.append(value)
    return result


def layout(vertices, faces):
    for kind, total in ((1, vertices), (2, faces)):
        for first in range(0, total, CHUNK):
            yield kind, first // CHUNK, min(CHUNK, total - first)


def bounds(kind, count, limits):
    if kind == 1:
        minimum = 3 * count + 4
        extension = 0
        if limits.depth and limits.nodes >= 2:
            extension = 5 + min(count, limits.nodes - 1) * (4 + limits.attribute)
            if limits.depth > 1:
                extension += 5 * (limits.nodes - 1)
        maximum = 15 * count + 4 + extension
    else:
        minimum, maximum = 4 * count, 16 * count
    return minimum, min(limits.payload, maximum)


class Cursor:
    def __init__(self, data, offset, check):
        self.data, self.base, self.check = memoryview(data), offset, check
        self.pos = 0

    @property
    def offset(self):
        return self.base + self.pos

    def take(self, size, end=None):
        end = len(self.data) if end is None else end
        if size > end - self.pos:
            self.check(False, 'structure', self.offset)
        start = self.pos
        self.pos += size
        return self.data[start:self.pos]

    def var(self, maximum, end=None):
        start, value = self.offset, 0
        for index in range(5):
            limit = len(self.data) if end is None else end
            self.check(self.pos < limit, 'varint', start)
            byte = self.take(1, end)[0]
            value |= (byte & 127) << (7 * index)
            if byte < 128:
                self.check(index == 0 or byte != 0, 'varint', start)
                self.check(value <= maximum, 'range', start)
                return value
        self.check(False, 'varint', start)


@dataclass(frozen=True)
class Result:
    vertices: int
    faces: int
    size: int
    sha256: str


class Operation:
    def __init__(self, limits, role, deadline=None):
        self.limits, self.role = limits, role
        self.deadline = time.monotonic() + limits.seconds if deadline is None else deadline
        self.attrs = 0
        self.minimum_raw = 0
        self.size = 0
        self.digest = hashlib.sha256()
        self.vertices = self.faces = 0

    def check(self, condition, category, offset=None):
        if not condition:
            raise MeshError(category, self.role, offset)

    def tick(self, offset=None):
        self.check(time.monotonic() < self.deadline, 'deadline', offset)

    def counts(self, vertices, faces, offset):
        l = self.limits
        self.check(vertices <= l.vertices, 'budget', offset)
        self.check(faces <= l.faces, 'budget', offset + 4)
        self.check(vertices or not faces, 'range', offset + 4)
        self.check(12 + 14 * vertices + 12 * faces <= l.raw, 'budget', offset)
        blocks = (vertices + 127) // 128 + (faces + 127) // 128
        self.check(blocks <= l.blocks, 'budget', offset)
        self.vertices, self.faces = vertices, faces
        return list(layout(vertices, faces))

    def raw_budget(self, size, offset):
        self.check(self.size + size <= self.limits.raw, 'budget', offset)

    def attr(self, size, offset):
        self.check(size <= self.limits.attribute and self.attrs + size <= self.limits.attributes,
                   'budget', offset)
        self.check(self.minimum_raw + self.attrs + size <= self.limits.raw, 'budget', offset)
        self.attrs += size

    def account(self, raw, offset):
        self.raw_budget(len(raw), offset)
        self.digest.update(raw)
        self.size += len(raw)

    def result(self):
        return Result(self.vertices, self.faces, self.size, self.digest.hexdigest())

    def block_header(self, header, expected, offset):
        kind, number, count, length = BLOCK.unpack(header)
        for actual, wanted, field in zip((kind, number, count), expected, (0, 1, 5)):
            self.check(actual == wanted, 'block', offset + field)
        minimum, maximum = bounds(kind, count, self.limits)
        self.check(length <= maximum, 'budget', offset + 7)
        self.check(length >= minimum, 'structure', offset + 7)
        return length

    def decode_block(self, header, payload, crc, expected, offset):
        kind, _, count = expected
        c = Cursor(payload, offset + BLOCK.size, self.check)
        raw = bytearray()
        self.raw_budget(count * (14 if kind == 1 else 12), offset)
        previous = [0, 0, 0]
        if kind == 1:
            points = []
            for _ in range(count):
                for axis in range(3):
                    token = c.offset
                    previous[axis] += unzig(c.var(2 * ((1 << 32) - 1)))
                    self.check(-(1 << 31) <= previous[axis] < 1 << 31, 'range', token)
                points.append(tuple(previous))
            attrs = self.extensions(c, count)
            for index, point in enumerate(points):
                value = attrs.get(index)
                raw += VERT.pack(*point, 65535 if value is None else len(value))
                if value is not None:
                    raw += value
        else:
            for index in range(count):
                restart = index % 32 == 0
                token = c.offset
                self.check(c.take(1)[0] == (32 if restart else 33), 'restart', token)
                for axis in range(3):
                    token = c.offset
                    maximum = self.vertices - 1
                    value = c.var(maximum if restart else 2 * maximum)
                    previous[axis] = value if restart else previous[axis] + unzig(value)
                    self.check(0 <= previous[axis] < self.vertices, 'range', token)
                raw += FACE.pack(*previous)
        self.check(c.pos == len(payload), 'structure', c.offset)
        actual = zlib.crc32(raw, zlib.crc32(payload, zlib.crc32(header)))
        self.check(U32.unpack(crc)[0] == actual, 'crc', c.offset)
        self.account(raw, offset)
        return bytes(raw)

    def extensions(self, c, count):
        token = c.offset
        size = U32.unpack(c.take(4))[0]
        self.check(size == len(c.data) - c.pos, 'structure', token)
        attrs = {}
        if not size:
            return attrs
        nodes = 0
        last = -1
        output_size = 14 * count

        def node():
            nonlocal nodes
            nodes += 1
            self.check(nodes <= self.limits.nodes, 'budget', c.offset)

        def group(end, depth):
            nonlocal last, output_size
            node()
            token = c.offset
            self.check(depth <= self.limits.depth, 'budget', token)
            self.check(c.take(1, end)[0] == 16, 'extension', token)
            token = c.offset
            length = U32.unpack(c.take(4, end))[0]
            self.check(0 < length <= end - c.pos, 'extension', token)
            end = c.pos + length
            while c.pos < end:
                self.tick(c.offset)
                if c.data[c.pos] == 16:
                    group(end, depth + 1)
                    continue
                node()
                token = c.offset
                self.check(c.take(1, end)[0] == 17, 'extension', token)
                token = c.offset
                index = c.var(count - 1, end)
                self.check(index > last, 'extension', token)
                last = index
                token = c.offset
                size = struct.unpack('<H', c.take(2, end))[0]
                self.check(size != 65535 and size <= end - c.pos, 'extension', token)
                self.attr(size, token)
                output_size += size
                self.raw_budget(output_size, token)
                attrs[index] = c.take(size, end)

        group(len(c.data), 1)
        self.check(c.pos == len(c.data), 'extension', c.offset)
        return attrs
