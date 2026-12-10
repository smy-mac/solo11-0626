"""Offline build, test, and measured two-process file workload."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import py_compile
import select
import shutil
import signal
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
import indexed_mesh_container
from indexed_mesh_container.files import execute, hard_deadline
import reference

PYTHON = sys.executable or shutil.which('python3') or os.readlink('/proc/self/exe')
TEST = [PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
LISTING = (1536, 127, 128, 32, 31, 0, 1536)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def read_limit(name):
    try:
        return (Path('/sys/fs/cgroup') / name).read_text().strip()
    except OSError:
        return 'unknown'


def environment():
    return dict(machine=platform.node(), architecture=platform.machine(), execution_platform=platform.platform(),
                host_platform=os.environ.get('BASELINE_HOST_PLATFORM', 'unknown'),
                image=os.environ.get('BASELINE_IMAGE', 'unknown'),
                image_digest=os.environ.get('BASELINE_IMAGE_DIGEST', 'unknown'), python=platform.python_version(),
                cgroup=dict(cpu_max=read_limit('cpu.max'), memory_max=read_limit('memory.max'),
                            pids_max=read_limit('pids.max')),
                network='workload uses local files and pipes only',
                module=str(Path(indexed_mesh_container.__file__).resolve()))


def tests(root, timeout, evidence):
    with (root / 'test.stdout').open('w+b') as out, (root / 'test.stderr').open('w+b') as err:
        proc = subprocess.Popen(TEST, cwd=ROOT, stdout=out, stderr=err, start_new_session=True)
        try:
            status = proc.wait(timeout=timeout)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            status = proc.wait()
            raise
        finally:
            out.seek(0)
            err.seek(0)
            evidence['tests'] = dict(command=TEST, status=status, stdout=out.read().decode(errors='replace'),
                                     stderr=err.read().decode(errors='replace'))
    require(status == 0, 'unittest failed')


def inputs(directory):
    hashes = []
    for worker in range(2):
        folder = directory / str(worker)
        folder.mkdir(parents=True)
        for i in range(6):
            raw = reference.raw(reference.workload(worker, i))
            (folder / f'{i}.raw').write_bytes(raw)
            hashes.append(hashlib.sha256(raw).hexdigest())
    return hashes


def worker(folder, gate, ready):
    require(os.write(ready, b'!') == 1, 'ready pipe')
    os.close(ready)
    require(os.read(gate, 1) == b'+', 'start pipe')
    os.close(gate)
    for i in range(6):
        for command, src, dst, extra in (
            ('encode', 'raw', 'imc', {}), ('decode', 'imc', 'decoded', {}),
            ('block', 'imc', 'vertex', dict(kind=1, number=8)),
            ('block', 'imc', 'face', dict(kind=2, number=12)),
            ('extract', 'imc', 'extract', dict(numbers=LISTING)),
        ):
            with hard_deadline(60, 'raw' if command == 'encode' else 'frame') as deadline:
                with (folder / f'{i}.{src}').open('rb', buffering=0) as source:
                    result = execute(command, source, folder / f'{i}.{dst}', deadline=deadline, **extra)
            print(json.dumps(dict(mesh=i, command=command, result=result)), flush=True)
    print(json.dumps(dict(finish_ns=time.monotonic_ns())), flush=True)


def extracted(model, listing):
    """Independent extract expectation: listing order faces, ascending vertices."""
    vertices, faces = model
    selected = [faces[number] for number in listing]
    used = sorted({vertex for face in selected for vertex in face})
    mapping = {vertex: new for new, vertex in enumerate(used)}
    return ([vertices[vertex] for vertex in used],
            [tuple(mapping[vertex] for vertex in face) for face in selected])


def expected_regions(frame, model, listing):
    """Source byte intervals an extract may return: head, tail, directory, needed blocks."""
    start, size = struct.unpack_from('<QI', frame, len(frame) - 76)
    regions = {(0, 14), (len(frame) - 80, len(frame)), (start, start + size)}
    needed = {(2, number // 128) for number in listing}
    for number in listing:
        needed.update((1, vertex // 128) for vertex in model[1][number])
    for index in range(struct.unpack_from('<I', frame, start)[0]):
        kind, number, position, span = struct.unpack_from('<BIQI', frame, start + 4 + 17 * index)
        if (kind, number) in needed:
            regions.add((position, position + span))
    return regions


def verify_outputs(directory):
    for worker_number in range(2):
        folder = directory / str(worker_number)
        reports = [json.loads(line) for line in (folder / 'stdout').read_text().splitlines()]
        extracts = {entry['mesh']: entry['result'] for entry in reports
                    if entry.get('command') == 'extract'}
        for i in range(6):
            model = reference.workload(worker_number, i)
            frame = (folder / f'{i}.imc').read_bytes()
            require(frame == reference.frame(model) and reference.interpret(frame) == model,
                    'independent frame validation')
            require((folder / f'{i}.decoded').read_bytes() == reference.raw(model), 'raw readback')
            vertices, faces = reference.records(model)
            require((folder / f'{i}.vertex').read_bytes() == vertices[-1], 'vertex slice')
            require((folder / f'{i}.face').read_bytes() == faces[-1], 'face slice')
            product = (folder / f'{i}.extract').read_bytes()
            expected = extracted(model, LISTING)
            require(product == reference.frame(expected), 'extract canonical bytes')
            require(reference.interpret(product) == expected, 'extract interpretation')
            report = extracts[i]
            regions = expected_regions(frame, model, LISTING)
            require(set(map(tuple, report['source_intervals'])) == regions,
                    'extract read intervals')
            require(report['source_bytes'] == sum(stop - start for start, stop in regions),
                    'extract source bytes')
            require(0 < report['staging_peak'] <= 16 << 20, 'extract staging bound')


def round_run(directory, end, evidence):
    end = min(end, time.monotonic() + 120)
    evidence['input_sha256'] = inputs(directory)
    gate, release = os.pipe()
    notice, ready = os.pipe()
    pids, reaped = {}, {}
    system = platform.system()
    require(system in ('Linux', 'Darwin'), 'unknown wait4 ru_maxrss units')
    scale = 1024 if system == 'Darwin' else 1
    try:
        for index in range(2):
            folder = directory / str(index)
            pid = os.fork()
            if pid == 0:
                os.close(release)
                os.close(notice)
                with (folder / 'stdout').open('w', buffering=1) as out, (folder / 'stderr').open('w', buffering=1) as err:
                    sys.stdout, sys.stderr = out, err
                    try:
                        worker(folder, gate, ready)
                    except BaseException:
                        traceback.print_exc()
                        os._exit(1)
                    os._exit(0)
            pids[pid] = folder
        os.close(gate)
        gate = None
        os.close(ready)
        ready = None
        for _ in range(2):
            require(bool(select.select([notice], [], [], max(0, end - time.monotonic()))[0]), 'barrier timeout')
            require(os.read(notice, 1) == b'!', 'worker died before barrier')
        start = time.monotonic_ns()
        require(os.write(release, b'++') == 2, 'release pipe')
        while len(reaped) != len(pids):
            for pid in pids.keys() - reaped.keys():
                actual, status, usage = os.wait4(pid, os.WNOHANG)
                if actual:
                    require(actual == pid, 'unexpected wait4 PID')
                    reaped[pid] = (os.waitstatus_to_exitcode(status), usage.ru_maxrss / scale)
                    require(reaped[pid][0] == 0, f'worker {pid} failed')
            require(time.monotonic() < end, 'round deadline')
            if len(reaped) != len(pids):
                time.sleep(.005)
    finally:
        for fd in (gate, release, notice, ready):
            if fd is not None:
                os.close(fd)
        for pid in pids.keys() - reaped.keys():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid in pids.keys() - reaped.keys():
            _, status, usage = os.wait4(pid, 0)
            reaped[pid] = (os.waitstatus_to_exitcode(status), usage.ru_maxrss / scale)
        evidence['workers'] = []
        for pid, folder in pids.items():
            logs = {name: (folder / name).read_text(errors='replace') if (folder / name).exists() else ''
                    for name in ('stdout', 'stderr')}
            evidence['workers'].append(dict(pid=pid, status=reaped[pid][0], peak_rss_kib=reaped[pid][1], **logs))
    finishes = [json.loads(log['stdout'].splitlines()[-1])['finish_ns'] for log in evidence['workers']]
    elapsed = (max(finishes) - start) / 1e9
    require(math.isfinite(elapsed) and elapsed > 0, 'invalid elapsed')
    require(all(log['peak_rss_kib'] > 0 for log in evidence['workers']), 'missing RSS')
    evidence.update(seconds=elapsed, throughput=12 / elapsed)
    verify_outputs(directory)
    require(time.monotonic() < end, 'round deadline including independent validation')
    evidence['independently_verified'] = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    scratch = Path(tempfile.mkdtemp(prefix='imc-baseline-'))
    report_dir = args.report_dir or scratch
    report_dir.mkdir(parents=True, exist_ok=True)
    report = dict(kind='systems-baseline-v1', environment=environment(),
                  command=['python3', '-B', *sys.argv], workload=dict(records=12, concurrency=2,
                  warmup=1, repetitions=3, seed=90731, vertices_per_mesh=1025, faces_per_mesh=1537,
                  vertex_block=8, face_block=12, extract_listing=list(LISTING)),
                  checks=[], measurements=[], rounds=[],
                  rss_method='maximum single measured worker lifetime ru_maxrss via direct wait4; Linux KiB, Darwin bytes / 1024')
    status = 1
    end = time.monotonic() + 600
    try:
        require(Path(indexed_mesh_container.__file__).resolve().is_relative_to(ROOT), 'unexpected module path')
        source_hashes = {}
        for dirname in ('indexed_mesh_container', 'tests', 'tools'):
            for source in sorted((ROOT / dirname).glob('*.py')):
                relative = str(source.relative_to(ROOT))
                py_compile.compile(str(source), str(scratch / (relative.replace('/', '-') + '.pyc')), doraise=True)
                source_hashes[relative] = hashlib.sha256(source.read_bytes()).hexdigest()
        report['source_sha256'] = source_hashes
        tests(scratch, max(0, end - time.monotonic()), report)
        for run in range(4):
            round_evidence = dict(warmup=run == 0)
            report['rounds'].append(round_evidence)
            require(time.monotonic() < end, 'suite deadline')
            round_run(scratch / f'round-{run}', end, round_evidence)
        require(time.monotonic() < end, 'suite deadline')
        hashes = report['rounds'][0]['input_sha256']
        require(all(run['input_sha256'] == hashes for run in report['rounds']), 'inputs changed between rounds')
        report['workload']['input_sha256'] = hashes
        measured = report['rounds'][1:]
        report['measurements'] = [dict(name='throughput', unit='meshes/s',
                                      value=statistics.median(run['throughput'] for run in measured)),
                                  dict(name='peak_rss', unit='KiB', value=max(log['peak_rss_kib']
                                       for run in measured for log in run['workers']))]
        report['checks'] = [dict(name=name, passed=True) for name in (
            'canonical bytes and independent array interpretation', 'streaming malformed inputs and limits',
            'local read isolation and stable diagnostics', 'two concurrent independent file workloads',
            'extract standalone products with per-export source byte and interval accounting',
            'SIGKILL before publication preserves output and restart verifies all three writers')]
        status = 0
    except Exception:
        report['failure'] = traceback.format_exc()
    report['status'] = status
    encoded = json.dumps(report, ensure_ascii=True, allow_nan=False)
    (report_dir / 'baseline.json').write_text(encoded + '\n')
    (report_dir / 'baseline.sha256').write_text(hashlib.sha256((encoded + '\n').encode()).hexdigest() + '\n')
    if args.report_dir:
        shutil.rmtree(scratch)
    print(encoded, flush=True)
    return status


if __name__ == '__main__':
    sys.exit(main())
