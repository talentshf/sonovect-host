"""Local Sonovect receipt protocol. No CLI, model-supplied paths or reply routing."""
from dataclasses import dataclass
import json
import re


@dataclass(frozen=True)
class Failure:
    code: str = 'unknown'
    job: str | None = None
    outage: bool = False
    delay: int | None = None


def job_id(value):
    return value if isinstance(value, str) and re.fullmatch('[a-f0-9]{32}', value) else None


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate field')
    return obj


SAFE = frozenset('authentication_required invalid_options empty_audio input_changed input_unreadable '
                 'invalid_file_count invalid_limits upload_limit_exceeded media_decode_failed '
                 'result_expired input_expired_submit_new_job idempotency_key_reused_with_different_input '
                 'invalid_local_path outside_input_root not_regular_file media_no_audio media_audio_track_unavailable '
                 'media_probe_timeout media_probe_failed media_probe_unavailable invalid_input_configuration '
                 'input_disabled invalid_transcription_options language_not_supported request_too_large '
                 'job_not_found queue_full prompt_not_supported_by_model'.split())
STATES = SAFE | frozenset('unknown unreachable backup_started backup pending mismatch '
                          'failed cancelled expired partial silence succeeded'.split())


def failure(stderr, modern):
    try:
        obj = json.loads(stderr.strip().splitlines()[-1], object_pairs_hook=unique)
    except (IndexError, ValueError, RecursionError):
        return Failure()
    if not isinstance(obj, dict):
        return Failure()
    if modern and obj == dict(stage='connect', code='service_unreachable', accepted=False,
                              job_id=None, next_action='check_service') and obj['accepted'] is False:
        return Failure('unreachable', outage=True)
    if job := job_id(obj.get('job_id')):
        return Failure('result_expired' if obj.get('code') == 'result_expired' else 'accepted', job)
    if set(obj) == {'error'} and isinstance(obj['error'], str):
        match = re.fullmatch(r'HTTP ([1-5][0-9]{2}): ([a-z0-9_]+)(?:; job_id=([a-f0-9]{32}))?', obj['error'])
        if match:
            status, code, job = match.groups()
            if job:
                return Failure('accepted', job)
            if status in ('401', '403'):
                return Failure('authentication_required')
            return Failure(code if code in SAFE else 'unknown')
    code = obj.get('code')
    if not isinstance(code, str) or code not in SAFE:
        return Failure()
    if (modern and code == 'queue_full' and obj.get('stage') == 'submit'
            and obj.get('accepted') is False and 'job_id' in obj and obj['job_id'] is None
            and obj.get('http_status') == 429 and obj.get('next_action') == 'backoff'
            and type(obj.get('retry_after')) is int and 0 <= obj['retry_after'] <= 5):
        return Failure(code, delay=obj['retry_after'])
    return Failure(code)

import fcntl
import hashlib
import os
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from typing import Callable


@dataclass(frozen=True)
class Turn:
    home: Path
    profile: str
    session: str
    sender: str
    event: str
    index: int
    created: float
    current: Callable[[], bool]


@dataclass(frozen=True)
class Outcome:
    code: str
    text: str = ''
    detail: str = ''


def fingerprint(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def save(path, record):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(json.dumps(record).encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    with directory(path.parent) as fd:
        os.fsync(fd)


@contextmanager
def directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        yield fd
    finally:
        os.close(fd)


WINDOW = 3600


class Revoked(Exception):
    pass


def private_dir(home):
    root = home / 'sonovect-receipts'
    root.mkdir(mode=0o700, exist_ok=True)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('invalid receipt store')
    return root


def claim(path):
    # Bounded lock stripes survive pruning and atomic receipt replacement.
    lock = path.parent / (path.name[:2] + '.lock')
    return os.fdopen(os.open(lock, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600), 'rb')


def load(path):
    with open(path, 'rb', opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK)) as src:
        info = os.fstat(src.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('unsafe state')
        return json.loads(src.read(4097), object_pairs_hook=unique)


def sweep(home, now=None):
    now = now or time.time()
    for path in private_dir(home).glob('*.json'):
        if not re.fullmatch(r'[0-9a-f]{64}[.]json', path.name):
            continue
        try:
            with claim(path) as owner:
                fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if now - load(path)['created'] >= WINDOW:
                    path.unlink()
        except (OSError, KeyError, TypeError, ValueError):
            continue  # Never treat a malformed active receipt as permission to submit.


def checked_digest(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('unsafe path')
    with open(path, 'rb', opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK)) as src:
        before = os.fstat(src.fileno())
        if not stat.S_ISREG(before.st_mode) or not before.st_size or before.st_nlink not in (1, 2):
            raise ValueError('invalid input')
        sha = hashlib.file_digest(src, 'sha256').hexdigest()
        if identity(before) != identity(path.lstat()):
            raise ValueError('input changed')
        return sha


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def recognize(turn, audio, client, target, language, prompt, *, short=False,
              budget=155, lookup_only=False, replay=False, rescue=False):
    if not turn.current():
        return Outcome('revoked')
    if not -5 <= time.time() - turn.created < WINDOW:
        return Outcome('expired')
    short = bool(short and budget >= 150)
    directory_path = private_dir(turn.home)
    op = fingerprint(str(turn.home), turn.profile, turn.session, turn.sender, turn.event,
                     turn.index, 'inbound-stt')
    path = directory_path / (op + '.json')
    deadline = time.monotonic() + budget
    with claim(path) as owner:
        try:
            fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return Outcome('in_progress')
        try:
            rec = load(path)
            if (rec['op'] != op or not job_id(rec['key']) or rec['state'] not in STATES
                    or (rec['job'] is not None and not job_id(rec['job']))
                    or (rec['state']=='pending' and not rec['job'])):
                return Outcome('corrupt')
            if not 0 <= max(0, time.time() - rec['created']) < WINDOW:
                return Outcome('expired')
            if rec['target'] != fingerprint(target) or rec['options'] != fingerprint(language, prompt):
                return Outcome('mismatch')
        except FileNotFoundError:
            if lookup_only:
                return Outcome('missing')
            rec = None
        except (OSError, KeyError, TypeError, ValueError):
            return Outcome('corrupt')

        def authorized():
            if not turn.current() or time.time() - rec['created'] >= WINDOW:
                raise Revoked

        detail = ''

        def finish(state, text=''):
            if state == 'partial' and (lookup_only or rescue):
                rec['partial_read'] = True
            rec['state'] = state
            save(path, rec)
            return Outcome(state, text, detail)

        def call(action, arg, **options):
            authorized()
            left = deadline - time.monotonic() - 3
            if left < 1:
                raise TimeoutError
            return client(action, arg, timeout=left, **options)

        def text_result(text, state='succeeded'):
            authorized()
            if not isinstance(text, str):
                return finish('pending' if rec['job'] else 'unknown')
            if not text.strip() and state == 'succeeded':
                return finish('silence')
            return finish(state, text.strip())

        try:
            redo = (rec and rec['state'] == 'unknown' and replay and not rec.get('replayed')
                    and rec.get('sync') == short and not rec['job'] and not lookup_only
                    and rec.get('sha256') == checked_digest(audio))
            if rec is None or redo:
                if redo:
                    rec['replayed'] = True
                else:
                    rec = dict(op=op, key=secrets.token_hex(16), target=fingerprint(target),
                           options=fingerprint(language, prompt), created=turn.created,
                           sha256=checked_digest(audio), sync=short, job=None, state='unknown')
                save(path, rec)  # crash after this point = possibly accepted
                action = 'transcribe' if short else 'submit'
                for attempt in range(2):
                    out = call(action, audio, key=rec['key'], language=language, prompt=prompt, digest=rec['sha256'],
                               authorize=lambda: turn.current() and time.time() - rec['created'] < WINDOW)
                    if not isinstance(out, Failure):
                        break
                    if out.job:
                        rec['job'] = out.job
                        break
                    if redo:
                        return finish('unknown')
                    if redo or attempt or out.delay is None or deadline - time.monotonic() < 10 + out.delay:
                        return finish(out.code)
                    time.sleep(out.delay)
                if isinstance(out, dict):
                    rec['job'] = job_id(out.get('job_id' if short else 'id'))
                    if short:
                        if rec['job']:
                            finish('pending')
                        return text_result(out.get('text'))
                if not rec['job']:
                    return finish('unknown')
                finish('pending')
            elif rec['state'] != 'pending' and not (lookup_only and rec['state'] == 'partial' and not rec.get('partial_read')):
                return Outcome(rec['state'])
            for _ in range(60):
                status = call('status', rec['job'])
                if isinstance(status, Failure):
                    return finish('result_expired' if status.code == 'result_expired' else 'pending')
                if status.get('id') != rec['job']:
                    return finish('mismatch')
                state = status.get('status')
                sources = status.get('sources', [])
                if not isinstance(sources,list) or len(sources)>1:
                    return finish('mismatch')
                if sources:
                    src = sources[0]
                    if not isinstance(src,dict) or src.get('sha256',rec['sha256']) != rec['sha256']:
                        return finish('mismatch')
                    if src.get('status') == 'failed':
                        error = src.get('error')
                        detail = 'source_1:' + (error if isinstance(error,str) and error in SAFE else 'failed')
                if state == 'partial' and not detail:
                    detail = 'source_1:incomplete'
                if state in ('failed', 'cancelled', 'expired'):
                    return finish(state)
                if state in ('queued', 'running'):
                    time.sleep(min(2, max(0, deadline - time.monotonic() - 3)))
                    continue
                if state not in ('succeeded', 'partial'):
                    return Outcome('pending')
                result = call('result', rec['job'])
                if isinstance(result, Failure):
                    return finish('result_expired' if result.code == 'result_expired' else 'pending')
                if isinstance(result, list) and len(result) == 1 and isinstance(result[0], dict):
                    return text_result(result[0].get('text'), state)
                return finish('partial' if state == 'partial' else 'pending')
        except Revoked:
            return Outcome('revoked')
        except (OSError, ValueError, subprocess.SubprocessError):
            return Outcome(rec['state'] if rec else 'invalid_input')
        return Outcome('pending')
