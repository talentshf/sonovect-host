"""Hermes native turn → scoped Sonovect. Never infer authority from message text."""
import json
import logging
from dataclasses import replace
from pathlib import Path
import re
import secrets
import sys
import tempfile
from urllib.parse import urlsplit

from agent.transcription_provider import TranscriptionProvider
from gateway import session_context as scope
from gateway.platforms.event import MessageType
from gateway.session_ingress_media import native_inputs_store, short_media_path
from hermes_constants import get_hermes_home
from hermes_cli.config import load_config

from . import core, recording
from .transport import Transport, duration, PATH

NAME = 'sonovect-native'
log = logging.getLogger(__name__)


def bound(key):
    return scope.bound_session_env('HERMES_SESSION_' + key)


def grant(index, requested=None):
    # Version-pinned: missing current event is a denial, not an env fallback.
    event = scope._SESSION_TURN_EVENT.get()
    route, session, actor = scope.bound_session_key(), bound('ID'), bound('ACTOR_ID')
    if (not event or not getattr(event, '_restored_native_input', False) or event.internal
            or not all((route, session, actor)) or type(index) is not int
            or not 0 <= index < len(event.media_urls)):
        raise PermissionError
    src = event.source
    home = get_hermes_home().resolve()
    platform = src.platform.value
    if (bound('CHAT_ID') != str(src.chat_id) or bound('PLATFORM') != platform
            or bound('THREAD_ID') != str(src.thread_id or '')
            or str(event.user_id if event.user_id is not None else src.user_id) != actor
            or (src.user_id and str(src.user_id) != actor)):
        raise PermissionError
    raw = event.media_urls[index]
    mime = event.media_types[index] if index < len(event.media_types) else ''
    if (requested is not None and requested != raw) or event.message_type != MessageType.VOICE:
        raise PermissionError
    if mime and mime != 'application/octet-stream' and not mime.startswith('audio/'):
        raise PermissionError
    path = Path(raw)
    root = native_inputs_store()
    if (not root.is_relative_to(home) or path.parent.parent != root or not path.is_absolute()
            or not re.fullmatch('[a-f0-9]{64}', path.parent.name) or path.resolve(strict=True) != path):
        raise PermissionError
    if not event.message_id:
        event.__dict__.setdefault('_sonovect_operation', secrets.token_hex(16))
    mid = event.message_id or event._sonovect_operation
    channel = core.fingerprint(route, session, platform, src.chat_id, src.thread_id, src.scope_id)
    info = path.lstat()
    if info.st_nlink != 1 and not (info.st_nlink == 2 and short_media_path(path)):
        raise PermissionError
    version = core.identity(info)
    profile = bound('PROFILE')
    sender = src.user_id
    if src.is_bot or info.st_size > 64*1024**2:
        raise PermissionError

    def current():
        return (event is scope._SESSION_TURN_EVENT.get() and get_hermes_home().resolve() == home
                and not event.internal and event._restored_native_input and event.source is src and not src.is_bot and sender == src.user_id
                and event.message_type == MessageType.VOICE and bound('PROFILE') == profile
                and src.platform.value == platform and bound('PLATFORM') == platform
                and bound('CHAT_ID') == str(src.chat_id) and bound('THREAD_ID') == str(src.thread_id or '')
                and index < len(event.media_urls) and path.resolve(strict=True) == path
                and (event.media_types[index] if index < len(event.media_types) else '') == mime
                and bound('ACTOR_ID') == actor and bound('ID') == session and scope.bound_session_key() == route
                and (event.message_id or getattr(event, '_sonovect_operation', None)) == mid
                and event.media_urls[index] == raw and core.identity(path.lstat()) == version
                and str(event.user_id if event.user_id is not None else src.user_id) == actor
                and core.fingerprint(route, session, platform, src.chat_id, src.thread_id, src.scope_id) == channel)

    turn = core.Turn(home, bound('PROFILE'), channel, actor, mid, index, event.timestamp.timestamp(), current)
    return turn, path


def connection(config):
    """Require the profile's restricted MCP and a separately approved origin and interpreter."""
    from agent.secret_scope import get_secret
    settings = config['plugins']['entries']['sonovect-host']['settings']
    if settings.get('token_plan_on_unreachable', False) is not False:
        raise PermissionError
    server = config['mcp_servers']['sonovect']
    env = server['env']
    target = settings['endpoint'].rstrip('/')
    parts = urlsplit(target)
    if (parts.scheme not in ('http', 'https') or not parts.hostname
            or parts.username is not None or parts.query or parts.fragment
            or parts.path or any(c.isspace() for c in target)
            or target != env.get('SONOVECT_URL', '').rstrip('/')):
        raise PermissionError
    binary = Path(settings['python'])
    command = Path(server['command'])
    if (not binary.is_absolute() or not binary.is_file()
            or not re.fullmatch(r'python(?:3(?:[.][0-9]+)?)?', binary.name)
            or not command.is_file() or command.name != 'sonovect-mcp'
            or command.parent not in (binary.parent, Path.home()/'.local/bin')):
        raise PermissionError
    with command.open('rb') as launcher:
        if launcher.readline(4096).rstrip() != b'#!' + bytes(binary):
            raise PermissionError
    root = Path(env.get('SONOVECT_MCP_INPUT_ROOT') or '/')
    home = get_hermes_home().resolve()
    if (server.get('enabled', True) is not True or server.get('args') or server.get('url')
            or env.get('SONOVECT_MCP_INPUT_MODE') != 'restricted'
            or not root.is_absolute() or not root.is_dir() or root.resolve() in (Path('/'), Path.home(), home)):
        raise PermissionError
    secrets = [k for k in ('SONOVECT_TOKEN_FILE','SONOVECT_TOKEN') if k in env]
    if len(secrets) != 1:
        raise PermissionError
    key = secrets[0]
    value = env[key]
    if match := re.fullmatch(r'[$][{]([A-Z_][A-Z0-9_]*)[}]', value):
        value = get_secret(match[1])
    if not value or '${' in value:
        raise PermissionError
    if key.endswith('_FILE'):
        file = Path(value)
        if not file.is_file() or not file.resolve().is_relative_to(home):
            raise PermissionError
    child = dict(HOME=str(Path.home()), PATH=PATH, LANG='en_US.UTF-8', SONOVECT_URL=target)
    child[key] = value
    return Transport(binary, child), target


def speech_settings(cfg):
    # Unrelated plugins and tools can reload while a recording is in flight.
    plugins = cfg['plugins']
    return (cfg['stt'], cfg.get('mcp_servers', {}).get('sonovect'), plugins['entries']['sonovect-host'],
            'sonovect-host' in plugins.get('enabled', ()), 'sonovect-host' in plugins.get('disabled', ()))


def token(turn, path):
    return core.fingerprint(str(turn.home),turn.event,turn.session,turn.sender,turn.index,str(path))


def prepare(*, file_path, provider, source=None, **kwargs):
    # This hook cannot submit. If dispatch stops here, the same native turn
    # may rescue the original. A textual failure marker never mints a grant.
    if provider != NAME or source != 'gateway' or recording.current_request() is not None:
        return
    event = scope._SESSION_TURN_EVENT.get()
    if not event or file_path not in event.media_urls:
        return
    try:
        turn, path = grant(event.media_urls.index(file_path), file_path)
        if turn.current():
            event.__dict__.setdefault('_sonovect_dispatch', set()).add(token(turn,path))
    except (ValueError, OSError, AttributeError):
        return


def handle(index, requested=None, hints=None):
    try:
        if recording.current_request() is not None:
            raise PermissionError
        turn, path = grant(index, requested)
        event = scope._SESSION_TURN_EVENT.get()
        already = getattr(event,'_gateway_pending_stt_clips',{}).get(str(path))
        if (already and already[0]) or getattr(event,'_gateway_pending_stt_transcripts',None):
            return core.Outcome('already_transcribed')
        prepared = token(turn, path) in getattr(event, '_sonovect_dispatch', set())
        if requested is not None and not prepared:
            raise PermissionError
        cfg = load_config()
        stt = cfg['stt']
        if stt.get('enabled', True) is not True or stt.get('provider') != NAME:
            raise PermissionError
        client, target = connection(cfg)
        granted = turn.current
        def still_allowed():
            if not granted():
                return False
            return speech_settings(cfg) == speech_settings(load_config())
        turn = replace(turn, current=still_allowed)
        if not turn.current() or core.checked_digest(path) != path.parent.name:
            raise PermissionError
        seconds = duration(path)
        if prepared:
            event._sonovect_dispatch.discard(token(turn,path))
        core.sweep(turn.home)
        defaults = stt.get('providers',{}).get('sonovect',{})
        language = defaults.get('language') or stt.get('language') or 'auto'
        prompt = stt.get('prompt') or ''
        resolved = event.__dict__.setdefault('_sonovect_hints', {})
        ref = token(turn, path)
        if hints:
            language = hints.get('language') or language
            prompt = hints.get('prompt', prompt)
            if not isinstance(language, str) or not isinstance(prompt, str):
                raise ValueError('invalid_hints')
            resolved[ref] = (language, prompt)
        else:
            language, prompt = resolved.get(ref, (language, prompt))
        answer = core.recognize(turn, path, client, target, language, prompt, short=0 < seconds <= 30,
                                budget=155, lookup_only=not prepared, rescue=requested is None)
        log.info('native_voice ref=%s provider=sonovect result=%s mode=%s',
                 core.fingerprint(turn.session, turn.event, index)[:16], answer.code,
                 'auto' if requested else 'resume')
        return answer
    except PermissionError:
        return core.Outcome('not_authorized')
    except Exception:
        return core.Outcome('input_or_configuration')


def direct(request, file_path, hints):
    # This route never grants the recovery tool or accepts file arguments from the caller.
    if scope._SESSION_TURN_EVENT.get() is not None:
        raise PermissionError
    cfg = load_config()
    plugins, stt = cfg['plugins'], cfg['stt']
    if (plugins['entries']['sonovect-host']['settings'].get('web_recording') is not True
            or 'sonovect-host' not in plugins.get('enabled', ())
            or 'sonovect-host' in plugins.get('disabled', ())
            or stt.get('enabled', True) is not True or stt.get('provider') != NAME):
        raise PermissionError
    path = Path(file_path)
    # macOS NamedTemporaryFile keeps the /var alias. Translate only that
    # system prefix, never resolve the recording itself through a symlink.
    if (sys.platform == 'darwin' and path.is_relative_to('/var/folders')
            and path.parent == Path(tempfile.gettempdir())
            and path.name.startswith('hermes-desktop-voice-')):
        physical = Path('/private') / path.relative_to('/')
        if path.parent.resolve(strict=True) != physical.parent:
            raise PermissionError
        path = physical
    turn = request.claim(path)

    def current():
        if scope._SESSION_TURN_EVENT.get() is not None or not turn.current():
            return False
        return speech_settings(cfg) == speech_settings(load_config())

    if not current():
        raise PermissionError
    seconds = duration(path)
    client, target = connection(cfg)
    previous = stt.get('providers', {}).get('sonovect', {})
    language = hints.get('language') or stt.get('language') or 'auto'
    # Hermes passes the global 'auto' even when the old named command pinned zh.
    if language == 'auto' and not stt.get(NAME, {}).get('language'):
        language = previous.get('language') or language
    prompt = hints.get('prompt', stt.get('prompt') or '')
    if not isinstance(language, str) or not isinstance(prompt, str):
        raise PermissionError
    core.sweep(turn.home)
    return core.recognize(replace(turn, current=current), path, client, target, language, prompt,
                          short=0 < seconds <= 30, budget=155)


class Provider(TranscriptionProvider):
    name = NAME

    def transcribe(self, file_path, **extra):
        try:
            request = recording.current_request()
            if request is not None:
                answer = direct(request, file_path, extra)
            else:
                event = scope._SESSION_TURN_EVENT.get()
                if not event or file_path not in event.media_urls:
                    raise PermissionError
                answer = handle(event.media_urls.index(file_path), file_path, extra)
        except PermissionError:
            answer = core.Outcome('not_authorized')
        except Exception as exc:
            log.warning('Transcription failed (%s)', type(exc).__name__)
            answer = core.Outcome('input_or_configuration')
        if answer.code in ('succeeded', 'backup') and answer.text:
            return dict(success=True, transcript=answer.text, provider=NAME)
        if answer.code == 'silence':
            return dict(success=True, transcript='', provider=NAME)
        return dict(success=False, transcript='', error=answer.code, provider=NAME)


def recover(args):
    if not isinstance(args, dict) or args.keys() - {'index'}:
        return dict(code='invalid_arguments', text='')
    out = handle(args.get('index', 0))
    return dict(code=out.code, text=out.text, detail=out.detail)


def recover_json(args, **kwargs):
    return json.dumps(recover(args), ensure_ascii=False)
