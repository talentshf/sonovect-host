"""Offline HTTP gate. Use -IB <script> <Hermes checkout> <synthetic.webm>."""
import asyncio
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
source, fixture = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
raw = fixture.read_bytes()
work = tempfile.TemporaryDirectory()
home = Path(work.name).resolve()
# Exercise the actual macOS /var/folders alias in one startup order.
tmp = tempfile.gettempdir() if sys.platform == 'darwin' and '--web-first' in sys.argv else str(home)
os.environ.clear()
os.environ.update(HOME=str(home), HERMES_HOME=str(home), TMPDIR=tmp,
                  PATH='/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin', PYTHONDONTWRITEBYTECODE='1')
os.chdir(home)
os.environ['HERMES_DASHBOARD_SESSION_TOKEN'] = secrets.token_urlsafe(40)
tempfile.tempdir = tmp
sys.path.insert(0, str(source))
from hermes_constants import get_hermes_home
assert get_hermes_home() == home
from hermes_cli.plugins import discover_plugins
from agent.transcription_registry import get_provider
from speech.transcription import transcriber as tr
from hermes_cli.config import load_config

settings = {'web_recording': True}
cfg = {'plugins': {'enabled': ['sonovect-host'], 'entries': {'sonovect-host': {'settings': settings}}},
       'stt': {'enabled': True, 'provider': 'sonovect-native', 'language': 'auto', 'prompt': '合成测试',
               'providers': {'sonovect': {'language': 'zh'}}}}
(home/'config.yaml').write_text(json.dumps(cfg))
plugin = home/'plugins/sonovect-host'
plugin.mkdir(parents=True)
for name in ('plugin.yaml', '__init__.py', 'core.py', 'native.py', 'transport.py', 'upload.py', 'recording.py'):
    shutil.copyfile(ROOT/name, plugin/name)
endpoint = 'http://127.0.0.1:8000'
if '--web-first' in sys.argv[3:]:
    from hermes_cli import web_server as web
discover_plugins(force=True)
provider = get_provider('sonovect-native')
assert provider is not None
native = sys.modules[type(provider).__module__]
from hermes_cli import web_server as web
from hermes_cli.web_routers import audio
import httpx
app = web.app
app.state.bound_host = '127.0.0.1'
app.state.auth_required = False
app.state.ui_surface = 'webapp'
config = load_config()
assert tr._get_provider(config['stt']) == provider.name
payload = {'data_url': 'data:audio/webm;base64,'+base64.b64encode(raw).decode(), 'mime_type':'audio/webm'}
headers = {web._SESSION_HEADER_NAME: web._SESSION_TOKEN}
requests = []

def local(action, arg, **kw):
    assert action == 'transcribe' and kw['authorize']()
    assert kw['digest'] == hashlib.sha256(raw).hexdigest()
    assert kw['prompt'] == '合成测试' and kw['language'] == 'zh'
    requests.append(kw['key'])
    return {'job_id': secrets.token_hex(16), 'text': '仅限合成测试'}

def check_connection():
    # Synthetic launcher, no installed client or service required.
    tools = home/'bin'
    tools.mkdir()
    python = tools/'python3'
    python.touch()
    launcher = tools/'sonovect-mcp'
    launcher.write_bytes(b'#!'+bytes(python)+b'\n')
    token_file = home/'placeholder'
    token_file.touch(mode=0o600)
    inputs = home/'inputs'
    inputs.mkdir()
    policy = {'endpoint': endpoint, 'python': str(python)}
    env = dict(SONOVECT_TOKEN_FILE=str(token_file), SONOVECT_URL=endpoint,
               SONOVECT_MCP_INPUT_ROOT=str(inputs), SONOVECT_MCP_INPUT_MODE='restricted')
    fixture_config = {'plugins': {'entries': {'sonovect-host': {'settings': policy}}},
                      'mcp_servers': {'sonovect': {'command': str(launcher), 'env': env}}}
    with patch.object(native, 'Transport') as transport:
        assert native.connection(fixture_config) == (transport.return_value, endpoint)
        for values, override in ((env, {'SONOVECT_URL': endpoint+'/other'}),
                                 (env, {'SONOVECT_MCP_INPUT_ROOT': str(home)}),
                                 (env, {'SONOVECT_MCP_INPUT_MODE': 'host'}),
                                 (policy, {'python': str(home/'missing')}),
                                 (policy, {'token_plan_on_unreachable': True})):
            with patch.dict(values, override):
                try:
                    native.connection(fixture_config)
                except PermissionError:
                    pass
                else:
                    raise AssertionError('unexpected connection')
        assert transport.call_count == 1


async def check():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as client:
        url = '/api/audio/transcribe'
        with ExitStack() as stack:
            conn = stack.enter_context(patch.object(native, 'connection', return_value=(local, endpoint)))
            fn = stack.enter_context(patch.object(provider, 'transcribe', wraps=provider.transcribe))
            refused = await client.post(url, json=payload)
            assert refused.status_code == 401 and not fn.called and not conn.called
            try:
                await audio.transcribe_audio_upload(audio.AudioTranscriptionRequest(**payload))
            except audio.HTTPException as e:
                assert e.status_code == 400
            else:
                raise AssertionError('bare handler invocation is not an authenticated request')
            assert not conn.called and fn.call_count == 1
            assert not Path(fn.call_args.args[0]).exists()
            response = await client.post(url, json=payload, headers=headers)
            assert response.status_code == 200, (response.status_code, fn.call_count, conn.call_count)
            assert response.json() == dict(ok=True, transcript='仅限合成测试', provider=provider.name)
            assert len(requests) == 1 and conn.call_count == 1 and fn.call_count == 2
            assert not Path(fn.call_args.args[0]).exists()
            first = requests[0]
            app.state.auth_required = True
            app.state.webapp_home = home
            wrong = await client.post(url, json=payload, headers={web._SESSION_HEADER_NAME: 'not-valid'})
            assert wrong.status_code == 401 and len(requests) == 1 and fn.call_count == 2
            gated = await client.post(url, json=payload, headers=headers)
            assert gated.status_code == 200 and len(requests) == 2, (gated.status_code, fn.call_count)
            assert gated.json() == response.json() and first != requests[-1]
            assert not native.recover({})['text']
            assert native.recording.current_request() is None
            # Header alone cannot make an arbitrary path or recording function authoritative.
            for src in ('gateway', 'voice_mode'):
                assert not tr.transcribe_audio(str(fixture), source=src)['success']
            assert conn.call_count == 2
            original = type(provider).transcribe.__get__(provider)
            held = []
            def reject_reuse(file_path, **hints):
                held.append(native.recording.current_request())
                assert not native.recover({})['text']
                result = original(file_path, **hints)
                assert not original(file_path, **hints)['success']
                return result
            fn.side_effect = reject_reuse
            async def chunks():
                data = json.dumps(payload).encode()
                yield data[:100]
                yield data[100:]
            pair = await asyncio.gather(*(client.post(url, content=chunks(), headers={
                **headers, 'Content-Type': 'application/json'}) for _ in range(2)))
            assert all(r.status_code == 200 for r in pair) and len(set(requests)) == len(requests) == 4
            assert len(held) == 2 and held[0] is not held[1]
            assert all(not g.active and not g.body and g.scope is None for g in held)
            def tamper(file_path, **hints):
                Path(file_path).write_bytes(raw + b'!')
                return original(file_path, **hints)
            def mixed(file_path, **hints):
                event = native.scope._SESSION_TURN_EVENT
                mark = event.set(object())
                try:
                    return original(file_path, **hints)
                finally:
                    event.reset(mark)
            def foreign(file_path, **hints):
                grant = native.recording.current_request()
                grant.home = home/'other'
                return original(file_path, **hints)
            def invalid_session(file_path, **hints):
                native.recording.current_request().scope['state']['session'] = False
                return original(file_path, **hints)
            def symlink(file_path, **hints):
                path = Path(file_path)
                with tempfile.NamedTemporaryFile() as target:
                    target.write(raw)
                    target.flush()
                    path.unlink()
                    path.symlink_to(Path(target.name).resolve())
                    return original(file_path, **hints)
            for bad in (tamper, symlink, mixed, foreign, invalid_session):
                fn.side_effect = bad
                denied = await client.post(url, json=payload, headers=headers)
                assert denied.status_code == 400 and conn.call_count == 4 and len(requests) == 4
                assert not Path(fn.call_args.args[0]).exists()
            fn.side_effect = None
            def failure(action, arg, **kw):
                history.append(action)
                if action == 'transcribe':
                    return native.core.Failure('accepted', job)
                assert arg == job
                if action == 'status':
                    return {'id': job, 'status': 'succeeded'}
                assert action == 'result'
                return [{'text': '仅限合成测试'}]
            history, job = [], secrets.token_hex(16)
            conn.return_value = (failure, endpoint)
            recovered = await client.post(url, json=payload, headers=headers)
            assert history == ['transcribe', 'status', 'result'] and recovered.json() == response.json()
            assert not native.recover({})['text'] and not Path(fn.call_args.args[0]).exists()
            errors = [native.core.Failure('unreachable', outage=True), TimeoutError(),
                      native.core.Failure('unknown'), native.core.Failure('authentication_required')]
            for error in errors:
                client_stub = Mock(side_effect=error) if isinstance(error, Exception) else Mock(return_value=error)
                conn.return_value = (client_stub, endpoint)
                refused = await client.post(url, json=payload, headers=headers)
                assert refused.status_code == 400 and client_stub.call_count == 1
                assert not Path(fn.call_args.args[0]).exists()
            def revoked(action, arg, **kw):
                assert kw['authorize']()
                disabled = json.loads(json.dumps(config))
                disabled['plugins']['entries']['sonovect-host']['settings']['web_recording'] = False
                with patch.object(native, 'load_config', return_value=disabled):
                    assert not kw['authorize']()
                native.recording.current_request().close()
                assert not kw['authorize']()
                return {'job_id': secrets.token_hex(16), 'text': '不得交付'}
            conn.return_value = (revoked, endpoint)
            assert (await client.post(url, json=payload, headers=headers)).status_code == 400
            assert not list(home.glob('hermes-desktop-voice-*'))
            assert all('仅限合成测试' not in f.read_text() for f in (home/'sonovect-receipts').glob('*.json'))
            # Exercise native cookie verification in this temporary Webapp only. The
            # provisioned test provider and the browser generation both belong to it.
            from hermes_cli import webapp_sign_in
            from hermes_cli.dashboard_auth.cookies import (SESSION_AT_COOKIE, SESSION_PROVIDER_COOKIE,
                                                          WEBAPP_SIGNIN_COOKIE, gateway_cookie_name)
            from starlette.requests import Request
            gw = webapp_sign_in.cookie_gateway(Request({'type':'http', 'app':app}))
            def cookie_headers():
                values = {SESSION_AT_COOKIE: headers[web._SESSION_HEADER_NAME],
                          SESSION_PROVIDER_COOKIE: 'session-token',
                          WEBAPP_SIGNIN_COOKIE: webapp_sign_in.binding(web._SESSION_TOKEN)}
                return {'Origin':'http://127.0.0.1', 'Cookie': '; '.join(
                    gateway_cookie_name(k, gw)+'='+v for k,v in values.items())}
            app.state.bound_port = 80
            conn.return_value = (local, endpoint)
            cookie_ok = await client.post(url, json=payload, headers=cookie_headers())
            assert cookie_ok.status_code == 200, ('cookie', cookie_ok.status_code)
            checked = []
            def signed_out(file_path, **hints):
                with patch.object(web, '_SESSION_TOKEN', secrets.token_urlsafe(40)):
                    checked.append(True)
                    return original(file_path, **hints)
            fn.side_effect = signed_out
            count = conn.call_count
            after_logout = await client.post(url, json=payload, headers=cookie_headers())
            assert checked and after_logout.status_code == 400 and conn.call_count == count, ('logout', after_logout.status_code)
            # Direct, unauthenticated provider probes above use the permanent fixture.
            uploads = [Path(call.args[0]) for call in fn.call_args_list if Path(call.args[0]) != fixture]
            assert uploads and all(not os.path.lexists(path) for path in uploads)
            assert not list(home.glob('hermes-desktop-voice-*'))
            print(json.dumps(dict(unauthenticated=401, bare=400, authenticated=200,
                                  cookie=cookie_ok.status_code, logout=after_logout.status_code,
                                  gated=gated.status_code, wrong=wrong.status_code, concurrent=len(pair),
                                  failures=len(errors), recovery=history, revoked=True, tmp_left=0,
                                  normal_uploads=len(requests), backend='mock')))

async def same_registry():
    from gateway.config import Platform
    from gateway.platforms.base import MessageEvent, MessageType, SessionSource
    from gateway.session_context import set_session_vars, clear_session_vars
    from gateway.session_envelope import _snapshot_native, restore_native
    from gateway.run_inbound_transcription import transcribe_one_clip
    from tools.registry import registry
    runner = Mock()
    runner.config.multiplex_profiles = False
    runner._adapter_flag.return_value = False
    runner._is_user_authorized_for_source.side_effect = lambda src, **kw: src.user_id == 'actor'
    runner.session_store._generate_session_key.return_value = 'route'
    source = SessionSource(platform=Platform.TELEGRAM, chat_id='c', user_id='actor')
    def rescue():
        value = registry.dispatch('sonovect_current_voice', {})
        return json.loads(value) if isinstance(value, str) else value
    outputs = []
    for case in ('auto', 'interrupted', 'accepted'):
        event = MessageEvent(text='', message_type=MessageType.VOICE, source=source, user_id='actor',
                             message_id=case, media_urls=[str(fixture)], media_types=['audio/webm'])
        event = restore_native(_snapshot_native(runner, event, None))
        assert event._restored_native_input and runner._is_user_authorized_for_source.called
        path = event.media_urls[0]
        token = set_session_vars(platform='telegram', chat_id='c', user_id='actor', actor_id='actor',
                                 session_key='route', session_id='turn', turn_event=event)
        calls = []
        job = secrets.token_hex(16)
        def backend(action, arg, **kw):
            calls.append(action)
            if action == 'transcribe':
                assert kw['authorize']() and kw['digest'] == hashlib.sha256(raw).hexdigest()
                if case == 'accepted':
                    return native.core.Failure('accepted', job)
                return {'job_id': job, 'text': '仅限合成测试'}
            assert arg == job
            if action == 'status':
                return {'id': job, 'status':'succeeded'}
            assert action == 'result'
            return [{'text':'仅限合成测试'}]
        try:
            secondary = Mock(side_effect=AssertionError('no second ASR'))
            with patch.object(native, 'connection', return_value=(backend, endpoint)):
                assert native.recording.current_request() is None and not rescue()['text']
                assert not (await asyncio.to_thread(tr.transcribe_audio, path, None, 'voice_mode'))['success']
                assert not calls
                if case == 'interrupted':
                    native.prepare(file_path=path, provider=provider.name, source='gateway')
                    text = rescue()['text']
                else:
                    text, _ = await transcribe_one_clip(path, tr.transcribe_audio, secondary)
                assert text == '仅限合成测试' and not rescue()['text']
                assert calls == (['transcribe', 'status', 'result'] if case == 'accepted' else ['transcribe'])
                assert not secondary.called
                outputs.append(dict(case=case, calls=calls, deliveries=1))
        finally:
            clear_session_vars(token)
    print(json.dumps(dict(voice=outputs, backend='mock')))

try:
    check_connection()
    asyncio.run(check())
    asyncio.run(same_registry())
finally:
    work.cleanup()
