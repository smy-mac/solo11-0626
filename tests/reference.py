"""Independent array-oriented oracle for canonical v1 files."""
import hashlib
import random
import struct
import zlib


def records(model):
    vertices, faces = model
    points = [struct.pack('<iiiH', *p, 65535 if a is None else len(a)) + (a or b'')
              for p, a in vertices]
    return points, [struct.pack('<III', *face) for face in faces]


def raw(model):
    points, faces = records(model)
    return struct.pack('<4sII', b'IMR1', len(points), len(faces)) + b''.join(points + faces)


def integer(n):
    if n < 128:
        return bytes([n])
    quotient, remainder = divmod(n, 128)
    return bytes([remainder + 128]) + integer(quotient)


def delta(new, old):
    return b''.join(integer(2 * abs(a - b) - (a < b)) for a, b in zip(new, old))


def envelope(v, f, blocks):
    frame = struct.pack('<4sBBII', b'IMC1', 1, 0, v, f)
    directory = struct.pack('<I', len(blocks))
    for kind, number, count, payload, recovered in blocks:
        header = struct.pack('<BIHI', kind, number, count, len(payload))
        data = header + payload + struct.pack('<I', zlib.crc32(header + payload + recovered))
        directory += struct.pack('<BIQI', kind, number, len(frame), len(data))
        frame += data
    return seal(frame, directory)


def seal(body, directory):
    tail = struct.pack('<4sQI', b'IMCE', len(body), len(directory))
    prefix = body + directory + tail + hashlib.sha256(body[:14] + directory + tail).digest()
    return prefix + hashlib.sha256(prefix).digest()


def frame(model):
    vertices, faces = model
    raw_points, raw_faces = records(model)
    blocks = []
    for first in range(0, len(vertices), 128):
        batch = vertices[first:first + 128]
        positions = [(0, 0, 0)] + [point for point, _ in batch]
        coords = b''.join(delta(b, a) for a, b in zip(positions, positions[1:]))
        attrs = b''.join(b'\x11' + integer(i) + struct.pack('<H', len(a)) + a
                         for i, (_, a) in enumerate(batch) if a is not None)
        root = b'\x10' + struct.pack('<I', len(attrs)) + attrs if attrs else b''
        blocks.append((1, first // 128, len(batch), coords + struct.pack('<I', len(root)) + root,
                       b''.join(raw_points[first:first + 128])))
    for first in range(0, len(faces), 128):
        batch = faces[first:first + 128]
        payload = b''.join(b'\x20' + b''.join(map(integer, face)) if i % 32 == 0 else
                           b'\x21' + delta(face, batch[i - 1]) for i, face in enumerate(batch))
        blocks.append((2, first // 128, len(batch), payload, b''.join(raw_faces[first:first + 128])))
    return envelope(len(vertices), len(faces), blocks)


def interpret(data):
    """Read canonical output independently using directory slices and arrays."""
    v, f = struct.unpack_from('<II', data, 6)
    start, length = struct.unpack_from('<QI', data, len(data) - 76)
    directory = data[start:start + length]
    if data != seal(data[:start], directory):
        raise ValueError('digest')
    points, faces = [], []
    for kind, _, pos, span in struct.iter_unpack('<BIQI', directory[4:]):
        count, size = struct.unpack_from('<HI', data, pos + 5)
        payload = iter(data[pos + 11:pos + 11 + size])
        previous = (0, 0, 0)

        def number():
            byte = next(payload)
            return byte if byte < 128 else byte - 128 + 128 * number()

        def triple(absolute=False):
            values = tuple(number() for _ in range(3))
            return values if absolute else tuple(old + (n // 2 if n % 2 == 0 else -(n + 1) // 2)
                                                 for old, n in zip(previous, values))

        if kind == 1:
            batch = []
            for _ in range(count):
                previous = triple()
                batch.append(previous)
            size = int.from_bytes(bytes(next(payload) for _ in range(4)), 'little')
            extension = bytes(payload)
            if len(extension) != size:
                raise ValueError('extension')
            attrs = {}
            if extension:
                if extension[0] != 16 or int.from_bytes(extension[1:5], 'little') != size - 5:
                    raise ValueError('root')
                payload = iter(extension[5:])
                while next(payload, None) == 17:
                    index = number()
                    length = next(payload) + 256 * next(payload)
                    attrs[index] = bytes(next(payload) for _ in range(length))
            batch = [(point, attrs.get(i)) for i, point in enumerate(batch)]
            points.extend(batch)
            recovered = b''.join(records((batch, []))[0])
        else:
            batch = []
            for index in range(count):
                restart = index % 32 == 0
                if next(payload) != (32 if restart else 33):
                    raise ValueError('tag')
                previous = triple(restart)
                if max(previous) >= v or min(previous) < 0:
                    raise ValueError('index')
                batch.append(previous)
            if next(payload, None) is not None:
                raise ValueError('payload')
            faces.extend(batch)
            recovered = b''.join(records(([], batch))[1])
        if zlib.crc32(data[pos:pos + span - 4] + recovered) != int.from_bytes(data[pos + span - 4:pos + span], 'little'):
            raise ValueError('crc')
    if (len(points), len(faces)) != (v, f):
        raise ValueError('counts')
    return points, faces


def workload(worker, index):
    rng = random.Random(90731 + worker * 100 + index)
    vertices, faces = [], []
    kind = index % 3
    for i in range(1025):
        if kind == 0:
            point = (i, i * 2, -i)
        elif kind == 1:
            edge = -(1 << 31) if i % 2 else (1 << 31) - 1
            point = (edge, -edge - 1, rng.randrange(-(1 << 31), 1 << 31))
        else:
            point = (i % 5, 0, 0)
        attr = rng.randbytes(i % 33) if kind == 2 and i % 11 == 0 else None
        vertices.append((point, attr))
    for i in range(1537):
        if kind == 0:
            face = tuple((i + j) % 1025 for j in range(3))
        elif kind == 1:
            face = tuple(rng.randrange(1025) for _ in range(3))
        else:
            face = (i % 6, i % 6, 0)
        faces.append(face)
    return vertices, faces
