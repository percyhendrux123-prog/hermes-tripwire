import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

PLUGIN = Path(__file__).resolve().parents[1] / 'tripwire'


class TestGrokTripwire(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.root, self.data = self.home / 'detached plugin', self.home / 'plugin data'
        shutil.copytree(PLUGIN, self.root)
        self.data.mkdir()

    def event(self, raw=None, **kw):
        env = dict(PATH=os.defpath, HOME=str(self.home), GROK_PLUGIN_ROOT=str(self.root),
                   GROK_PLUGIN_DATA=str(self.data), GROK_HOOK_EVENT='permission_denied')
        manifest = json.loads((self.root / '.grok-plugin/plugin.json').read_text())
        hooks = self.root / manifest['hooks']
        [group] = json.loads(hooks.read_text())['hooks']['PermissionDenied']
        [hook] = group['hooks']
        self.assertFalse(hook.get('failClosed'))
        payload = dict(hookEventName='permission_denied', hook_event_name='PermissionDenied',
                       sessionId='fixture', toolName='run_terminal_cmd', toolUseId='call',
                       toolInput={'command': 'SYNTHETIC_PRIVATE'}, toolInputTruncated=False)
        payload.update(kw)
        p = subprocess.run([hooks.parent / hook['command']], cwd=self.home, text=True,
                           capture_output=True, timeout=3, env=env,
                           input=json.dumps(payload) if raw is None else raw)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, '', ''))

    def test_private_five_field_denial(self):
        self.event()
        path = self.data / 'tripwire/events.jsonl'
        raw = path.read_text()
        row = json.loads(raw)
        self.assertEqual(set(row), {'ts', 'profile', 'kind', 'tool', 'how'})
        self.assertEqual((row['tool'], row['kind'], row['how']), ('run_terminal_cmd', 'permission_denied', 'unspecified'))
        self.assertNotIn('SYNTHETIC_PRIVATE', raw)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_fail_open_without_fabricating_refusal(self):
        self.event(raw='{')
        self.event(hookEventName='post_tool_use_failure')
        self.assertFalse((self.data / 'tripwire').exists())
