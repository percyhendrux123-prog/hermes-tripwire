#!/usr/bin/env python3
"""Observe Grok's PermissionDenied metadata; never infer why a denial occurred."""
import json
import os
from pathlib import Path
import runpy
import sys


def main():
    root = Path(os.environ.get('GROK_PLUGIN_ROOT') or os.environ['CLAUDE_PLUGIN_ROOT']).resolve(strict=True)
    if root != Path(__file__).resolve().parents[1]:
        return
    core = runpy.run_path(str(root / 'hooks/tripwire_hook.py'))
    limit = core['MAX_STDIN']
    raw = sys.stdin.buffer.read(limit + 1)
    if len(raw) > limit:
        return
    event = json.loads(raw.decode('utf-8'))
    if event['hookEventName'] not in ('permission_denied', 'PermissionDenied'):
        return
    data = os.environ.get('GROK_PLUGIN_DATA') or os.environ['CLAUDE_PLUGIN_DATA']
    if not os.path.isabs(data):
        return
    row = core['build_event']({'hook_event_name': 'PermissionDenied', 'tool_name': event.get('toolName')})
    override = os.environ.get('TRIPWIRE_FILE')
    path = Path(os.path.expanduser(override)) if override else Path(data) / 'tripwire/events.jsonl'
    if path.is_absolute():
        core['write_event'](row, str(path))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        pass  # advisory observer only
