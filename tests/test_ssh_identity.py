"""Exercise the production SSH identity reader against deterministic /proc snapshots."""
import contextlib
import io
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


source = (Path(__file__).resolve().parents[1] / 'scripts/lib/ssh.sh').read_text(encoding='utf-8')
reader = source.split('_ssh_login_identity() {', 1)[1].split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0]


class LoginIdentity(unittest.TestCase):
    def setUp(self):
        self.processes = {}
        self.add(10, 1, 0, 'sshd-session', 'sshd-session: alice [postauth]')
        self.add(11, 10, 1000, 'sshd-session', 'sshd-session: alice@pts/2')
        self.add(12, 11, 1000, 'bash', '-bash')
        self.add(13, 12, 0, 'sudo.ws', 'sudo', '-i')
        self.add(14, 13, 0, 'sudo.ws', 'sudo', '-i')
        self.add(15, 14, 0, 'bash', '-bash')
        self.add(16, 15, 0, 'bash', 'bash', 'vh-access.sh', 'verify')

    def add(self, pid, parent, uid, binary, *args):
        self.processes[pid] = dict(parent=parent, ids=(uid, uid), exe='/usr/bin/' + binary,
                                   owner=0, mode=0o4755, args=args)

    def read(self, mode='', user='alice', uid='1000'):
        def proc(path):
            return self.processes[int(path.split('/')[2])]

        def read_file(path, *args, **kwargs):
            p = proc(path)
            if path.endswith('/cmdline'):
                return io.BytesIO(('\0'.join(p['args']) + '\0').encode())
            if path.endswith('/status'):
                return io.StringIO('PPid: %d\nUid: %d %d 0 0\n' % (p['parent'], *p['ids']))
            if path.endswith('/stat'):
                pid = int(path.split('/')[2])
                return io.StringIO(f'{pid} (a)b) S ' + '0 ' * 18 + str(pid * 100))
            raise AssertionError(path)

        def binary(path):
            if path == '/usr/bin/sudo':
                return '/usr/bin/sudo.ws'
            return proc(path)['exe'] if path.startswith('/proc/') else path

        def info(path):
            p = proc(path)
            return SimpleNamespace(st_mode=stat.S_IFREG | p['mode'], st_uid=p['owner'])

        def account(name):
            return SimpleNamespace(pw_name=name, pw_uid={'alice': 1000, 'root': 0}[name], pw_shell='/usr/bin/bash')

        output = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules, pwd=SimpleNamespace(getpwnam=account)))
            stack.enter_context(patch.object(sys, 'argv', ['-', user, uid] + ([mode] if mode else [])))
            stack.enter_context(patch.object(os, 'getppid', return_value=16))
            stack.enter_context(patch.object(os, 'readlink', binary))
            stack.enter_context(patch.object(os, 'stat', info))
            stack.enter_context(patch.object(os.path, 'samefile', lambda a, b: binary(a) == binary(b)))
            stack.enter_context(patch('builtins.open', read_file))
            stack.enter_context(contextlib.redirect_stdout(output))
            with self.assertRaises(SystemExit) as result:
                exec(reader, {})
        return result.exception.code, output.getvalue().strip()

    def test_connection_time_is_monitor_start_not_later_session_start(self):
        for binary, suffix in [('sshd', 'priv'), ('sshd-session', 'priv'), ('sshd-session', 'postauth')]:
            with self.subTest(binary=binary, suffix=suffix):
                self.add(10, 1, 0, binary, f'{binary}: alice [{suffix}]')
                self.add(11, 10, 1000, binary, f'{binary}: alice@pts/2')
                self.assertEqual(self.read(), (0, '10:1000'))
                self.assertEqual(self.read(user='', uid=''), (0, 'alice'))

    def test_reject_wrong_monitor_or_account(self):
        for pid, key, value in [(10, 'args', ('sshd-session: alice [preauth]',)),
                                (10, 'args', ('sshd-session: bob [postauth]',)),
                                (10, 'exe', '/other/sshd-session'), (10, 'ids', (0, 1000)),
                                (11, 'ids', (1000, 0)), (11, 'mode', 0o775), (11, 'owner', 1000)]:
            with self.subTest(pid=pid, key=key, value=value), patch.dict(self.processes[pid], {key: value}):
                self.assertNotEqual(self.read()[0], 0)
        self.assertNotEqual(self.read(user='bob')[0], 0)
        self.assertNotEqual(self.read(uid='1001')[0], 0)

    def test_login_shell_with_and_without_sudo_pty_monitor(self):
        self.assertEqual(self.read('sudo-i'), (0, '10:1000'))
        self.processes[15]['parent'] = 13
        self.processes[13]['args'] = ('/usr/bin/sudo', '-k', '-i')
        self.assertEqual(self.read('sudo-i'), (0, '10:1000'))

    def test_reject_unrelated_root_shell_or_sudo(self):
        for pid, key, value in [(15, 'parent', 12), (15, 'ids', (1000, 1000)),
                                (13, 'args', ('sudo', '-s')), (13, 'args', ('sudo', '-i', 'bash')),
                                (13, 'exe', '/other/sudo'), (13, 'mode', 0o4775),
                                (12, 'ids', (0, 0)), (13, 'parent', 13)]:
            with self.subTest(pid=pid, key=key, value=value), patch.dict(self.processes[pid], {key: value}):
                self.assertNotEqual(self.read('sudo-i')[0], 0)


if __name__ == '__main__':
    unittest.main()
