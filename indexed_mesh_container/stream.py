"""Incremental sessions and indexed file access."""
import hashlib
import zlib

from .codec import (BLOCK, END, ENTRY, FACE, HEAD, RAW, TAIL, U32, VERT,
                    Limits, MeshError, Operation, bounds, leb, zig)


def write_all(writer, data, op, offset):
    view = memoryview(data)
    while view:
        op.tick(offset)
        part = view[:op.limits.io]
        count = writer(part)
        op.check(type(count) is int and 0 < count <= len(part), 'io', offset)
        view = view[count:]
        offset += count


class Session(Operation):
    role_name = ''

    def __init__(self, callback, limits=Limits(), *, deadline=None):
        self.busy = False
        self.reset(callback, limits, deadline=deadline)

    def reset(self, callback=None, limits=None, *, deadline=None):
        if self.busy:
            self.reentered = True
            raise MeshError('reentry', self.role, self.offset)
        self._release()
        super().__init__(limits or getattr(self, 'limits', Limits()), self.role_name, deadline)
        self.callback = callback
        self.state = 'active' if callback is not None else 'unbound'
        self.offset = 0
        self.pending = bytearray()
        self.reentered = False
        self.machine = self.parse() if callback is not None else None
        self.need = next(self.machine) if self.machine is not None else None

    def _release(self):
        machine = getattr(self, 'machine', None)
        if machine is not None:
            machine.close()
        self.machine = self.callback = None
        self.pending = bytearray()

    def _enter(self):
        if self.busy:
            self.reentered = True
            raise MeshError('reentry', self.role, self.offset)
        self.check(self.state == 'active', 'state', self.offset)
        self.busy = True

    def _fail(self):
        self.state = 'failed'
        self._release()

    def feed(self, data):
        self._enter()
        try:
            self.tick(self.offset)
            view = memoryview(data).cast('B')
            while view:
                self.tick(self.offset)
                self.check(self.need is not None, 'trailing', self.offset)
                size = min(self.need - len(self.pending), len(view), self.limits.io)
                self.pending.extend(view[:size])
                self.offset += size
                view = view[size:]
                if len(self.pending) == self.need:
                    piece, self.pending = self.pending, bytearray()
                    self.need = self.machine.send(piece)
                    self.check(not self.reentered, 'reentry', self.offset)
        except BaseException:
            self._fail()
            raise
        finally:
            self.busy = False

    def finish(self):
        self._enter()
        try:
            self.tick(self.offset)
            self.check(self.need is None, 'truncated', self.offset)
            try:
                self.machine.send(None)
            except StopIteration:
                pass
            self.check(not self.reentered, 'reentry', self.offset)
            self.tick(self.offset)
            self.state = 'finished'
            self._release()
            return self.result()
        except BaseException:
            self._fail()
            raise
        finally:
            self.busy = False

    def call(self, *args):
        try:
            result = self.callback(*args)
        except MeshError:
            raise
        except OSError as exc:
            raise MeshError('io', 'output', self.offset) from exc
        except Exception as exc:
            raise MeshError('callback', self.role, self.offset) from exc
        self.check(not self.reentered, 'reentry', self.offset)
        self.tick(self.offset)
        return result


class Encoder(Session):
    role_name = 'raw'

    def parse(self):
        raw_header = yield RAW.size
        magic, vertices, faces = RAW.unpack(raw_header)
        self.check(magic == b'IMR1', 'magic', 0)
        plan = self.counts(vertices, faces, 4)
        self.minimum_raw = 12 + 14 * self.vertices + 12 * self.faces
        self.account(raw_header, 0)
        header = HEAD.pack(b'IMC1', 1, 0, vertices, faces)
        directory_size = 4 + ENTRY.size * len(plan)
        minimum = HEAD.size + directory_size + END
        for kind, _, count in plan:
            low, high = bounds(kind, count, self.limits)
            self.check(low <= high, 'budget', 4)
            minimum += BLOCK.size + low + 4
        self.check(minimum <= self.limits.frame, 'budget', 4)
        wire = hashlib.sha256()
        position = 0

        def emit(data, reserve=0):
            nonlocal position
            self.check(position + len(data) + reserve <= self.limits.frame, 'budget', self.offset)
            write_all(self.call, data, self, position)
            wire.update(data)
            position += len(data)

        emit(header)
        directory = bytearray(U32.pack(len(plan)))
        reserve = minimum - HEAD.size
        for kind, number, count in plan:
            reserve -= BLOCK.size + bounds(kind, count, self.limits)[0] + 4
            raw, payload, attrs = bytearray(), bytearray(), bytearray()
            previous = [0, 0, 0]
            attr_count = 0
            for index in range(count):
                start = self.offset
                if kind == 1:
                    self.raw_budget(len(raw) + VERT.size, start)
                    record = yield VERT.size
                    *values, size = VERT.unpack(record)
                    raw += record
                    if size != 65535:
                        self.check(self.limits.depth >= 1 and
                                   2 + attr_count <= self.limits.nodes, 'budget', start + 12)
                        self.attr(size, start + 12)
                        self.raw_budget(len(raw) + size, start + 12)
                        self.check(len(attrs) + 4 + size + 9 + len(payload) +
                                   3 * (count - index) <= self.limits.payload, 'budget', start + 12)
                        value = (yield size) if size else b''
                        attrs += b'\x11' + leb(index) + record[-2:] + value
                        raw += value
                        attr_count += 1
                else:
                    self.raw_budget(len(raw) + FACE.size, start)
                    record = yield FACE.size
                    values = FACE.unpack(record)
                    raw += record
                    restart = index % 32 == 0
                    payload.append(32 if restart else 33)
                for axis, value in enumerate(values):
                    if kind == 2:
                        self.check(value < vertices, 'range', start + 4 * axis)
                    payload += leb(value if kind == 2 and restart else zig(value - previous[axis]))
                previous = values
                self.check(len(payload) <= self.limits.payload, 'budget', start)
            if kind == 1:
                extension_size = 5 + len(attrs) if attrs else 0
                self.check(len(payload) + 4 + extension_size <= self.limits.payload,
                           'budget', self.offset)
                payload += U32.pack(extension_size)
                if attrs:
                    payload += b'\x10' + U32.pack(len(attrs)) + attrs
            self.account(raw, self.offset - len(raw))
            block = BLOCK.pack(kind, number, count, len(payload))
            crc = zlib.crc32(raw, zlib.crc32(payload, zlib.crc32(block)))
            span = BLOCK.size + len(payload) + 4
            directory += ENTRY.pack(kind, number, position, span)
            emit(block + payload + U32.pack(crc), reserve)
        yield None  # Confirm EOF before emitting the directory and footer.
        prefix = TAIL.pack(b'IMCE', position, len(directory))
        digest = hashlib.sha256(header + directory + prefix).digest()
        emit(directory)
        emit(prefix + digest)
        emit(wire.digest())


class Decoder(Session):
    role_name = 'frame'

    def parse(self):
        self.check(HEAD.size <= self.limits.frame, 'budget', 0)
        header = yield HEAD.size
        plan = frame_plan(self, header)
        raw_header = RAW.pack(b'IMR1', self.vertices, self.faces)
        self.minimum_raw = 12 + 14 * self.vertices + 12 * self.faces
        self.account(raw_header, 0)
        wire = hashlib.sha256(header)
        entries = []
        reserve = 4 + ENTRY.size * len(plan) + END
        reserve += sum(BLOCK.size + bounds(kind, count, self.limits)[0] + 4
                       for kind, _, count in plan)
        for expected in plan:
            reserve -= BLOCK.size + bounds(expected[0], expected[2], self.limits)[0] + 4
            start = self.offset
            block = yield BLOCK.size
            size = self.block_header(block, expected, start)
            self.check(self.offset + size + 4 + reserve <= self.limits.frame, 'budget', start + 7)
            payload = yield size
            crc = yield 4
            raw = self.decode_block(block, payload, crc, expected, start)
            entries.append((*expected[:2], start, self.offset - start))
            for piece in (block, payload, crc):
                wire.update(piece)
            self.call(expected[0], expected[1], expected[1] * 128, raw)
        start = self.offset
        count = yield 4
        self.check(U32.unpack(count)[0] == len(plan), 'directory', start)
        directory = bytearray(count)
        for wanted in entries:
            offset = self.offset
            entry = yield ENTRY.size
            check_entry(self, ENTRY.unpack(entry), wanted, offset)
            directory += entry
        footer = yield END
        check_tail(self, header, directory, footer, start, start + len(directory))
        wire.update(directory)
        wire.update(footer[:48])
        self.check(wire.digest() == footer[48:], 'wire_digest', self.offset - 32)
        yield None


def frame_plan(op, header):
    magic, version, reserved, vertices, faces = HEAD.unpack(header)
    op.check(magic == b'IMC1', 'magic', 0)
    op.check(version == 1, 'version', 4)
    op.check(reserved == 0, 'reserved', 5)
    plan = op.counts(vertices, faces, 6)
    minimum = HEAD.size + 4 + ENTRY.size * len(plan) + END
    for kind, _, count in plan:
        low, high = bounds(kind, count, op.limits)
        op.check(low <= high, 'budget', 6)
        minimum += BLOCK.size + low + 4
    op.check(minimum <= op.limits.frame, 'budget', 6)
    return plan


def check_entry(op, actual, wanted, offset):
    for value, expected, field in zip(actual, wanted, (0, 1, 5, 13)):
        op.check(value == expected, 'directory', offset + field)


def check_tail(op, header, directory, footer, start, offset):
    magic, position, size = TAIL.unpack_from(footer)
    op.check(magic == b'IMCE', 'magic', offset)
    op.check(position == start, 'directory', offset + 4)
    op.check(size == len(directory), 'directory', offset + 12)
    digest = hashlib.sha256(header + directory + footer[:16]).digest()
    op.check(digest == footer[16:48], 'directory_digest', offset + 16)


def drive(reader, session):
    """Read until genuine EOF and finish a session, aborting on reader error."""
    try:
        while True:
            session.tick(session.offset)
            data = reader.read(session.limits.io)
            session.check(isinstance(data, (bytes, bytearray)) and len(data) <= session.limits.io,
                          'io', session.offset)
            if not data:
                return session.finish()
            session.feed(data)
    except OSError as exc:
        session._fail()
        raise MeshError('io', session.role, session.offset) from exc
    except BaseException:
        session._fail()
        raise


def read_block(reader, kind, number, limits=Limits(), *, deadline=None):
    """Read one block from a stable seekable stream; return its raw bytes."""
    op = Operation(limits, 'frame', deadline)
    read_total = 0

    def read_at(position, size):
        nonlocal read_total
        op.check(read_total + size <= limits.frame, 'budget', position)
        op.tick(position)
        reader.seek(position)
        data = bytearray()
        while len(data) < size:
            op.tick(position + len(data))
            wanted = min(limits.io, size - len(data))
            piece = reader.read(wanted)
            op.check(isinstance(piece, (bytes, bytearray)) and len(piece) <= wanted,
                     'io', position + len(data))
            op.check(bool(piece), 'truncated', position + len(data))
            data.extend(piece)
        read_total += size
        return data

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
    selected = None
    for index, expected in enumerate(plan):
        op.tick()
        relative = 4 + ENTRY.size * index
        entry = ENTRY.unpack_from(directory, relative)
        span = entry[3]
        check_entry(op, entry, (*expected[:2], position, span), start + relative)
        low, high = bounds(expected[0], expected[2], limits)
        op.check(low + 15 <= span <= high + 15 and position + span <= start,
                 'directory', start + relative + 13)
        if expected[:2] == (kind, number):
            selected = position, span, expected
        position += span
    op.check(position == start, 'directory', start)
    op.check(selected is not None, 'block_number')
    position, span, expected = selected
    block = read_at(position, BLOCK.size)
    length = op.block_header(block, expected, position)
    op.check(length + 15 == span, 'directory', position + 7)
    payload = read_at(position + BLOCK.size, length)
    crc = read_at(position + BLOCK.size + length, 4)
    return op.decode_block(block, payload, crc, expected, position), expected[2]
