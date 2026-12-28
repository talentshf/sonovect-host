"""Run the installed product outside the Hermes interpreter and its dependency graph."""
import json
import os
from pathlib import Path
import stat
import socket
import time
import subprocess

from .core import Failure, failure, identity, job_id, unique


FORMATS = 'wav,mp3,ogg,flac,aac,mov,matroska,webm,mp4,m4a,amr,aiff'


def duration(path):
    # A seekable regular fd, no playlists, adjacent resources, or remote URLs.
    with open(path, 'rb', opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK)) as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise ValueError('not_regular')
        r = subprocess.run(['ffprobe','-v','error','-protocol_whitelist','fd','-format_whitelist',FORMATS,
                            '-fd','0','-max_streams','128','-select_streams','a:0','-show_entries',
                            'stream=codec_name,channels:format=duration','-of','json','-i','fd:'],
                           stdin=src, capture_output=True, timeout=8, env={'PATH': PATH}, check=True)
        value = json.loads(r.stdout)
        stream = value['streams'][0]
        if not stream.get('codec_name') or not stream.get('channels'):
            raise ValueError('media_no_audio')
        return float(value.get('format',{}).get('duration') or 0)


PATH = '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin'


def guarded(cmd, env, spec, authorize, timeout):
    # Duplex stdin: grant the exact frozen bytes after the SDK's preflight, not
    # just before spawning. A dead or timed-out parent cannot authorize a POST.
    end = time.monotonic() + timeout
    parent, child = socket.socketpair()
    with parent, child, subprocess.Popen(cmd, env=env, stdin=child, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, encoding='utf-8') as p:
        child.close()
        try:
            parent.settimeout(timeout)
            parent.sendall(json.dumps(spec).encode() + b'\n')
            if parent.recv(1) == b'?':
                ok = authorize() and time.monotonic() < end - 1
                parent.sendall(b'Y' if ok else b'N')
            out, err = p.communicate(timeout=max(.01, end - time.monotonic()))
            return subprocess.CompletedProcess(cmd,p.returncode,out,err)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()


class Transport:
    def __init__(self, python, env):
        self.env = env
        self.binary = [str(python), '-B', '-P']
        self.cli = self.binary + ['-m', 'sonovect.cli']
        help_text = subprocess.run(self.cli + ['submit','--help'], env=env, timeout=8,
                                   capture_output=True, check=True).stdout
        self.modern = b'--error-json' in help_text

    def __call__(self, action, arg, *, timeout, **options):
        if action in ('transcribe','submit'):
            cmd = self.binary + [str(Path(__file__).with_name('upload.py'))]
            authorize = options.pop('authorize')
            data = dict(options, action=action, path=str(arg), identity=identity(arg.lstat()), modern=self.modern)
        elif action in ('status','result') and job_id(arg):
            cmd = self.cli + [action, arg]
            data = None
        else:
            raise ValueError('invalid_operation')
        if self.modern:
            cmd.append('--error-json')
        if data is not None:
            proc = guarded(cmd, self.env, data, authorize, timeout)
        else:
            proc = subprocess.run(cmd, env=self.env, stdin=subprocess.DEVNULL, capture_output=True,
                                  encoding='utf-8', timeout=timeout)
        if proc.returncode not in (0,2) or (proc.returncode and not proc.stdout):
            return failure(proc.stderr, self.modern and proc.returncode == 1)
        try:
            value = json.loads(proc.stdout, object_pairs_hook=unique)
        except (ValueError, RecursionError):
            return Failure()
        if action == 'result':
            return value if isinstance(value, list) else Failure()
        return value if isinstance(value, dict) else Failure()
