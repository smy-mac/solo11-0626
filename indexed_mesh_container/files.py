"""Shared command operations with validated atomic file publication."""
import contextlib
import fcntl
import hashlib
import os
from pathlib import Path
import signal
import stat
import time

from .codec import Limits, MeshError, Operation, RAW
from .extract import extract
from .stream import Decoder, Encoder, drive, read_block, write_all

PREFIX = '.imc-private-'


def identity(info):
    return info.st_dev, info.st_ino


@contextlib.contextmanager
def publication(path, source, op, barrier, aliases=()):
    path = Path(path)
    op.check(path.name and not path.name.startswith(PREFIX), 'target')
    token = PREFIX + hashlib.sha256(os.fsencode(path.name)).hexdigest()
    lock, stage = path.parent / (token + '.lock'), path.parent / (token + '.tmp')
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    lock_fd = os.open(lock, os.O_CREAT | os.O_RDWR | flags, 0o600)
    try:
        info = os.fstat(lock_fd)
        op.check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
                 info.st_nlink == 1 and not info.st_mode & 0o077, 'target')
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise MeshError('busy', 'output') from exc

        def check_target():
            try:
                info = path.lstat()
            except FileNotFoundError:
                return
            op.check(stat.S_ISREG(info.st_mode), 'target')
            op.check(identity(info) != identity(source) and
                     all(identity(info) != identity(alias) for alias in aliases), 'same_file')

        check_target()
        try:
            info = stage.lstat()
        except FileNotFoundError:
            pass
        else:
            op.check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
                     info.st_nlink == 1 and not info.st_mode & 0o077, 'target')
            stage.unlink()
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fd = os.open(stage, os.O_CREAT | os.O_EXCL | os.O_RDWR | flags, 0o600)
            with os.fdopen(fd, 'w+b', buffering=0) as temporary:
                try:
                    yield temporary
                    op.tick()
                    os.fsync(temporary.fileno())
                    if barrier is not None:
                        barrier()
                    op.tick()
                    check_target()
                    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
                    replaced = False
                    try:
                        try:
                            os.replace(stage, path)
                            replaced = True
                        finally:
                            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
                        os.fsync(directory)
                    except (OSError, MeshError) as exc:
                        if replaced:
                            raise MeshError('commit_uncertain', 'output') from exc
                        raise
                finally:
                    stage.unlink(missing_ok=True)
        finally:
            os.close(directory)
    finally:
        os.close(lock_fd)


def execute(command, reader, output=None, *, kind=None, number=None, numbers=None,
            aliases=(), limits=Limits(), deadline=None, barrier=None):
    role = 'raw' if command == 'encode' else 'frame'
    op = Operation(limits, 'output', deadline)
    deadline = op.deadline
    if command == 'verify':
        result = drive(reader, Decoder(lambda *_: None, limits, deadline=deadline))
        return summary(result, result.sha256, result.size)
    if command not in ('encode', 'decode', 'block', 'extract'):
        raise ValueError(command)
    source = os.fstat(reader.fileno())
    if command in ('block', 'extract') and not stat.S_ISREG(source.st_mode):
        raise MeshError('input_type', role)
    with publication(output, source, op, barrier, aliases=aliases) as stage:
        digest = hashlib.sha256()
        size = 0

        def store(data):
            nonlocal size
            op.check(size + len(data) <= limits.staging, 'budget', size)
            write_all(stage.write, data, op, size)
            digest.update(data)
            size += len(data)
            return len(data)

        if command == 'encode':
            result = drive(reader, Encoder(store, limits, deadline=deadline))
            stage.seek(0)
            verified = drive(stage, Decoder(lambda *_: None, limits, deadline=deadline))
            op.check(verified == result, 'readback', 0)
            report = summary(result, digest.hexdigest(), size)
        elif command == 'decode':
            def receive(_kind, _number, _first, raw):
                if size == 0:
                    store(RAW.pack(b'IMR1', decoder.vertices, decoder.faces))
                store(raw)

            decoder = Decoder(receive, limits, deadline=deadline)
            result = drive(reader, decoder)
            if not size:
                store(RAW.pack(b'IMR1', result.vertices, result.faces))
            op.check(size == result.size and digest.hexdigest() == result.sha256, 'readback', 0)
            report = summary(result, digest.hexdigest(), size)
        elif command == 'block':
            try:
                raw, count = read_block(reader, kind, number, limits, deadline=deadline)
            except OSError as exc:
                raise MeshError('io', role) from exc
            store(raw)
            report = dict(scope='index_and_block', kind='vertex' if kind == 1 else 'face',
                          number=number, first=128 * number, records=count, size=size,
                          sha256=digest.hexdigest())
        else:
            if numbers is None:
                raise ValueError(command)
            report, expected = extract(reader, numbers, store, limits, deadline=deadline)
            stage.seek(0)
            verified = drive(stage, Decoder(lambda *_: None, limits, deadline=deadline))
            op.check(verified == expected, 'readback', 0)
        if command != 'encode':
            stage.seek(0)
            replay = hashlib.sha256()
            remaining = size
            while remaining:
                op.tick(size - remaining)
                data = stage.read(min(limits.io, remaining))
                op.check(bool(data), 'readback', size - remaining)
                replay.update(data)
                remaining -= len(data)
            op.check(not stage.read(1) and replay.digest() == digest.digest(), 'readback', size)
    return report


def summary(result, digest, size):
    return dict(scope='full', records=result.vertices + result.faces, vertices=result.vertices,
                faces=result.faces, size=size, sha256=digest)


@contextlib.contextmanager
def hard_deadline(seconds, role):
    """Interrupt blocking CLI I/O on the main thread."""
    def expired(*_):
        raise MeshError('deadline', role)

    deadline = time.monotonic() + seconds
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield deadline
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
