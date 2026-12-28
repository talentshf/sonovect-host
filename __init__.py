"""Sonovect native speech provider for Hermes."""


def register(ctx):
    from .native import Provider, prepare, recover_json
    if ctx.get_config('web_recording') is True:
        from .recording import install
        install()
    ctx.register_hook('pre_transcription', prepare)
    ctx.register_transcription_provider(Provider())
    name = 'sonovect_current_voice'
    ctx.register_tool(name=name, toolset='sonovect-host', handler=recover_json,
        schema={'name': name, 'description': '仅在本轮语音自动听写未完成时使用。只查原回执，或接续明确未提交的本轮附件。不要另投路径、猜测任务号或转云。',
                'parameters': {'type': 'object', 'properties': {'index': {'type': 'integer', 'minimum': 0}},
                               'additionalProperties': False}})
