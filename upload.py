"""Private child. Only the host passes a grant (stdin); never expose as an MCP tool."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

from sonovect.client import Client
from sonovect.models import Options


def identity(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


class BoundClient(Client):
    def request(self, method, path, **kwargs):
        if method == 'POST':
            # Use the object opened and checked by the product, not a second
            # path lookup. Freeze this one small, bounded native voice in RAM.
            files = kwargs['files']
            sync = path == '/v1/audio/transcriptions'
            name, source, mime = files['file'] if sync else files[0][1]
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink not in (1, 2) or not 0 < info.st_size <= 64*1024**2
                    or identity(info) != self.grant['identity']):
                raise ValueError('input_changed')
            source.seek(0)
            payload = source.read(info.st_size)
            if (hashlib.sha256(payload).hexdigest() != self.grant['digest']
                    or identity(os.fstat(source.fileno())) != self.grant['identity']
                    or identity(Path(self.grant['path']).lstat()) != self.grant['identity']):
                raise ValueError('input_changed')
            os.write(0, b'?')
            if os.read(0, 1) != b'Y':
                raise PermissionError('revoked')
            part = (name, payload, mime)
            kwargs['files'] = {'file': part} if sync else [('files', part)]
        return super().request(method, path, **kwargs)


def main():
    spec = json.loads(sys.stdin.readline())
    client = BoundClient()
    client.grant = spec
    try:
        path, key = spec['path'], spec['key']
        language = None if spec['language']=='auto' else spec['language']
        opts = {}
        if spec['modern']:
            from sonovect.inputs import Policy
            opts['policy'] = Policy('host')
        if spec['action'] == 'transcribe':
            result = client.transcribe(path, language=language, prompt=spec['prompt'], idempotency_key=key, **opts)
        else:
            selected = Options(language=language, context=spec['prompt'])
            result = client.submit([path], selected, key, **opts)
            result = {k: result[k] for k in ('id','status')}
        print(json.dumps(result))
    finally:
        client.close()


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        receipt = getattr(exc, 'receipt', None) if '--error-json' in sys.argv else None
        if not receipt:
            import re
            match = re.fullmatch(r'HTTP [1-5][0-9]{2}: [a-z0-9_]+(?:; job_id=[a-f0-9]{32})?', str(exc))
            receipt = {'error': match[0] if match else 'unknown'}
        print(json.dumps(receipt), file=sys.stderr)
        sys.exit(1)
