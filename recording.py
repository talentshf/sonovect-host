"""Bind one authenticated Hermes recording POST to its bytes, never to a path."""
import base64
from contextvars import ContextVar
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
from threading import Lock
import time

from hermes_constants import get_hermes_home, get_process_hermes_home

from . import core

URL = '/api/audio/transcribe'
# Native limit is 25 MiB decoded. Bound the temporary JSON mirror independently.
MAX_BODY = 36 * 1024**2
_state = None


def install():
    # Hermes loads a separate plugin module per profile, but serves one HTTP app.
    # Share the ContextVar (never its value) even if the launch profile loads last.
    from hermes_cli.web_server import app
    global _state
    _state = app.state
    if get_hermes_home().resolve() == get_process_hermes_home().resolve() and not hasattr(_state, 'sonovect_requests'):
        requests = ContextVar('sonovect_recording', default=None)
        app.add_middleware(RecordingGate, requests=requests)
        _state.sonovect_requests = requests


def current_request():
    requests = getattr(_state, 'sonovect_requests', None)
    return requests.get() if requests is not None else None


class RecordingGate:
    def __init__(self, app, requests):
        self.app, self.requests = app, requests

    async def __call__(self, scope, receive, send):
        if (scope['type'] != 'http' or scope['method'] != 'POST' or scope['path'] != URL):
            return await self.app(scope, receive, send)
        grant = Recording(scope)
        token = self.requests.set(grant)

        async def observe():
            # Never consume early, replay, or alter a frame. Hermes still runs all auth,
            # profile selection, body limits, validation and temporary-file cleanup.
            frame = await receive()
            if frame['type'] == 'http.disconnect':
                grant.close()
            elif frame['type'] == 'http.request' and grant.active:
                chunk = frame.get('body', b'')
                if grant.complete or len(grant.body) + len(chunk) > MAX_BODY:
                    grant.close()
                else:
                    grant.body.extend(chunk)
                    grant.complete = not frame.get('more_body', False)
            return frame

        try:
            await self.app(scope, observe, send)
        finally:
            grant.close()
            self.requests.reset(token)


class Recording:
    def __init__(self, scope):
        self.scope = scope
        self.body = bytearray()
        self.active, self.complete = True, False
        self.once = Lock()

    def close(self):
        self.active = False
        self.body.clear()
        self.scope = None

    def authorized(self, home):
        from hermes_cli import web_server as web
        from hermes_cli.web_routers.audio import transcribe_audio_upload
        from starlette.requests import Request
        scope = self.scope
        if (not self.active or not self.complete or current_request() is not self
                or get_hermes_home().resolve() != home or not scope
                or scope.get('app') is not web.app or scope.get('endpoint') is not transcribe_audio_upload):
            return False
        request = Request(scope)
        principal = getattr(request.state, 'native_http_principal', None)
        if principal:
            return (principal.get('purpose') == 'native-http'
                    and Path(principal['profile_id']).resolve() == home)
        if getattr(web.app.state, 'auth_required', False):
            from hermes_cli.dashboard_auth import Session
            from hermes_cli import webapp_sign_in
            session = getattr(request.state, 'session', None)
            binding = webapp_sign_in.sign_in_of(request)
            return (isinstance(session, Session) and session.expires_at > time.time()
                    and (binding is None or webapp_sign_in.is_current(binding)))
        return web._has_valid_session_token(request)

    def claim(self, path):
        # The audio handler has now resolved the authenticated request's profile.
        home = get_hermes_home().resolve()
        if not self.authorized(home) or not self.once.acquire(blocking=False):
            raise PermissionError
        try:
            data = json.loads(self.body, object_pairs_hook=core.unique)['data_url']
            expected = hashlib.sha256(base64.b64decode(data.strip().split(',', 1)[1], validate=True)).hexdigest()
        finally:
            self.body.clear()
        info = path.lstat()
        version = core.identity(info)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_mode & 0o077 or not 0 < info.st_size <= 25 * 1024**2
                or core.checked_digest(path) != expected):
            raise PermissionError

        def current():
            return (self.authorized(home) and path.resolve(strict=True) == path
                    and core.identity(path.lstat()) == version)

        operation = secrets.token_hex(16)
        return core.Turn(home, 'web', operation, 'http', operation, 0, time.time(), current)
