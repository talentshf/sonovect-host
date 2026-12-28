# Sonovect for Hermes

Use a [Sonovect](https://github.com/talentshf/sonovect) server for incoming voice messages and browser dictation in Hermes. The native provider is `sonovect-native`. The `sonovect-host` toolset provides `sonovect_current_voice` for optional recovery within the current turn.

The provider checks the sender, profile and audio file before uploading a voice message. Dictation follows the profile selected by the authenticated Hermes audio route. Profiles on a shared gateway use their own connection, settings and receipts. The recovery tool takes only a zero-based attachment index. It cannot submit arbitrary paths or forward audio to a backup provider. Per-profile receipts in `sonovect-receipts` retain job identifiers and fingerprints for recovery without storing the transcript.

## Install

Use a Hermes build with native transcription providers, the gateway input store and the web recording route. This plugin uses internal Hermes interfaces and targets macOS and Linux. Install FFprobe with the `fd` protocol and a Sonovect client with host input policy support (tested with 0.5.1). Keep the client in its own Python environment. Configure one restricted `sonovect` MCP server per profile first.

```sh
hermes plugins install https://github.com/talentshf/sonovect-host.git
hermes plugins enable sonovect-host --no-allow-tool-override
```

Merge these fields with the profile's existing settings. Use your own absolute paths. The Python path must match the interpreter on the first line of the installed `sonovect-mcp` launcher. Keep the launcher next to Python or in the user's local bin directory. Use a dedicated input directory, separate from the profile root. Store the token under the profile home with owner-only access or reference a Hermes secret using `SONOVECT_TOKEN` in place of `SONOVECT_TOKEN_FILE`.

```yaml
plugins:
  entries:
    sonovect-host:
      settings:
        endpoint: https://speech.example.org
        python: /path/to/venv/bin/python
        web_recording: true
mcp_servers:
  sonovect:
    command: /path/to/venv/bin/sonovect-mcp
    env:
      SONOVECT_URL: https://speech.example.org
      SONOVECT_TOKEN_FILE: /path/to/profile/sonovect.token
      SONOVECT_MCP_INPUT_MODE: restricted
      SONOVECT_MCP_INPUT_ROOT: /path/to/audio-inbox
stt:
  enabled: true
  provider: sonovect-native
  language: auto
```

Use an origin without path, query or credentials. The two endpoint settings must match. Prefer HTTPS. HTTP sends audio and authorization data in clear text on the configured network. Only grant the recovery toolset on channels that should have it.

On a shared gateway, install the same plugin version and enable web recording on the launch profile and each profile that uses dictation. Restart the gateway when idle after installation or when changing web recording support. The recording middleware must be installed before the first HTTP request.

## Updates

```sh
hermes plugins check-updates
hermes plugins update sonovect-host
```

Hermes compares the installed commit with the default branch on GitHub. Every push to that branch can be offered as an update, including documentation changes. Use a branch for work in progress. A pinned installation does not follow the branch. Automatic installation depends on each profile's Hermes policy and review checks. Restart an idle gateway after updating to load the new code.

## Offline integration checks

Run with the Hermes environment's Python from this repository. Use a short synthetic WebM with an audio track. The test creates a disposable profile and replaces the transcription transport with an in-process stub. It checks profile and file authorization, endpoint pinning, cookie logout, concurrency, recovery, duplicate delivery and temporary file cleanup.

```sh
python -I -B tests/integration.py /path/to/hermes-agent /path/to/synthetic.webm
python -I -B tests/integration.py /path/to/hermes-agent /path/to/synthetic.webm --web-first
```
