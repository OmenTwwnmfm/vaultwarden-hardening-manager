#!/usr/bin/env python3
import argparse
import base64
import codecs
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import struct
import subprocess
import sys
import tempfile
import time

import paramiko


class IntegrationFailure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise IntegrationFailure(message)


@contextmanager
def report_step(label):
    try:
        yield
    except IntegrationFailure:
        raise
    except Exception as error:
        # Paramiko exceptions and PTY output need not be safe to print verbatim.
        raise IntegrationFailure(f"{label}: {type(error).__name__}") from None


def quiet_run(arguments, input_text=None):
    result = subprocess.run(
        arguments,
        input=input_text,
        text=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    require(result.returncode == 0, "fixture command failed")


def write_private(path, content, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(mode)


def fixture(arguments):
    work = Path(arguments.work)
    credentials = {
        "user": "vhmaccess",
        "other": "vhmlegacy",
        "key_user": "vhmkey",
        "accounts": {
            name: {
                "password": secrets.token_urlsafe(24),
                "seed": base64.b32encode(secrets.token_bytes(20)).decode("ascii"),
            }
            for name in ("root", "vhmaccess", "vhmlegacy", "vhmkey")
        },
        "port": 2222,
        "work": str(work),
    }
    quiet_run(
        ["chpasswd"],
        "".join(
            name + ":" + account["password"] + "\n"
            for name, account in credentials["accounts"].items()
        ),
    )
    credentials["accounts"]["sudo"] = {
        "seed": base64.b32encode(secrets.token_bytes(20)).decode("ascii"),
    }
    keys = Path(arguments.key_file).parent
    seed_directory = Path(arguments.seed_file).parent.parent
    for name in ("root", "managed", "keyonly", "wrong"):
        key = paramiko.RSAKey.generate(2048)
        private_file = work / f"{name}.key"
        key.write_private_key_file(str(private_file))
        private_file.chmod(0o600)
        public_key = f"{key.get_name()} {key.get_base64()}\n"
        if name == "root":
            root_keys = Path("/root/.ssh")
            root_keys.mkdir(mode=0o700, exist_ok=True)
            root_keys.chmod(0o700)
            write_private(root_keys / "authorized_keys", public_key)
            write_private(keys / "root", public_key, mode=0o644)
        elif name == "managed":
            write_private(arguments.key_file, public_key, mode=0o644)
        elif name == "keyonly":
            write_private(keys / credentials["key_user"], public_key, mode=0o644)
    for name in ("root", credentials["user"], credentials["key_user"]):
        seed_file = seed_directory / name / "totp"
        seed_file.parent.mkdir(parents=True, exist_ok=True)
        seed_file.parent.chmod(0o700)
        write_private(
            seed_file,
            credentials["accounts"][name]["seed"] + '\n" TOTP_AUTH\n" WINDOW_SIZE 3\n',
        )
    write_private(
        seed_directory / "root" / "sudo-totp",
        credentials["accounts"]["sudo"]["seed"] + '\n" TOTP_AUTH\n" WINDOW_SIZE 3\n',
    )
    write_private(work / "fixture.json", json.dumps(credentials))


def totp(credentials, username, token_mode="correct"):
    if token_mode == "recovery":
        return credentials["accounts"][username]["recovery"]
    def calculate(account, step):
        seed = credentials["accounts"][account]["seed"]
        digest = hmac.new(
            base64.b32decode(seed + "=" * (-len(seed) % 8)),
            struct.pack(">Q", step), hashlib.sha1,
        ).digest()
        offset = digest[-1] & 15
        return (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1000000

    step = int(time.time()) // 30
    number = calculate(username, step)
    valid_codes = {calculate(username, step + offset) for offset in range(-3, 4)}
    if token_mode == "wrong":
        while number in valid_codes:
            number = (number + 1) % 1000000
    elif token_mode == "foreign":
        other = credentials["user"] if username == "root" else "root"
        candidates = [calculate(other, step + offset) for offset in (0, -1, 1)]
        number = next((value for value in candidates if value not in valid_codes), None)
        require(number is not None, "could not isolate account-specific TOTP codes")
    return f"{number:06d}"


def connect(credentials, username, method):
    with report_step(f"SSH TCP connection for {username} ({method})"):
        transport = paramiko.Transport(
            socket.create_connection(("127.0.0.1", credentials["port"]), timeout=10)
        )
    try:
        with report_step(f"SSH handshake for {username} ({method})"):
            transport.banner_timeout = 10
            transport.auth_timeout = 10
            transport.start_client(timeout=10)
            host_line = (Path(credentials["work"]) / "hostkey.pub").read_text().split()
            expected_host = paramiko.Ed25519Key(data=base64.b64decode(host_line[1]))
            require(transport.get_remote_server_key() == expected_host, "unexpected SSH host key")
        return transport
    except BaseException:
        transport.close()
        raise


def execute_id(transport, username, method):
    label = f"SSH session for {username} ({method})"
    with report_step(f"{label}, open channel"):
        channel = transport.open_session(timeout=10)
    try:
        with report_step(f"{label}, execute command"):
            channel.exec_command("/usr/bin/id -u")
            require(channel.recv_exit_status() == 0, "authenticated command failed")
            return channel.recv(1024).decode().strip()
    finally:
        with report_step(f"{label}, close channel"):
            channel.close()


def legacy_login(credentials, username, expected, password=False):
    method = "publickey" if username == "root" and not password else "password"
    transport = connect(credentials, username, method)
    success = False
    try:
        try:
            if username == "root" and not password:
                key = paramiko.RSAKey.from_private_key_file(
                    str(Path(credentials["work"]) / "root.key")
                )
                transport.auth_publickey(username, key)
            else:
                secret = credentials["accounts"][username]["password"]
                transport.auth_password(username, secret, fallback=False)
            success = transport.is_authenticated()
        except paramiko.AuthenticationException:
            success = False
        except Exception as error:
            raise IntegrationFailure(f"SSH legacy authentication for {username} ({method}): {type(error).__name__}") from None
        require(success == expected, f"unexpected legacy SSH result for {username} using {method}")
        if success:
            result = execute_id(transport, username, method)
            require((result == "0") == (username == "root"), "unexpected legacy account")
    finally:
        transport.close()


def profile_login(credentials, username, mode, key_mode=None, password_mode="correct", token_mode="correct"):
    transport = connect(credentials, username, mode)
    prompts_seen = {"password": 0, "token": 0}
    password = credentials["accounts"][username]["password"]
    password = password if password_mode == "correct" else "" if password_mode == "missing" else password + "!"
    if key_mode is None:
        key_mode = "root" if username == "root" else "keyonly" if username == credentials["key_user"] else "managed"

    def respond(_title, _instructions, prompts):
        answers = []
        for prompt, echo in prompts:
            require(not echo, "authentication requested an echoed secret")
            if "verification" in prompt.lower() or "code" in prompt.lower():
                prompts_seen["token"] += 1
                answers.append("" if token_mode == "missing" else totp(credentials, username, token_mode))
            elif "password" in prompt.lower():
                prompts_seen["password"] += 1
                answers.append(password)
            else:
                raise IntegrationFailure("unexpected authentication challenge")
        return answers

    try:
        if mode.startswith("key") and key_mode != "missing":
            key = paramiko.RSAKey.from_private_key_file(
                str(Path(credentials["work"]) / f"{key_mode}.key")
            )
            transport.auth_publickey(username, key)
            if mode != "key":
                require(not transport.is_authenticated(), "SSH accepted a public key alone")
        if mode in ("password", "key_password"):
            if mode == "key_password":
                prompts_seen["password"] += 1
            transport.auth_password(username, password, fallback=False)
        elif mode != "key":
            transport.auth_interactive(username, respond)
    except paramiko.AuthenticationException:
        transport.close()
        return None, prompts_seen
    except IntegrationFailure:
        transport.close()
        raise
    except Exception as error:
        transport.close()
        raise IntegrationFailure(f"SSH profile authentication for {username} ({mode}): {type(error).__name__}") from None
    except BaseException:
        transport.close()
        raise
    if not transport.is_authenticated():
        transport.close()
        return None, prompts_seen
    return transport, prompts_seen


def positive_login(credentials):
    transport, prompts = profile_login(credentials, credentials["user"], "key_password_totp")
    require(transport is not None, "three-factor SSH login was rejected")
    require(prompts["password"] > 0 and prompts["token"] > 0, "SSH skipped a required challenge")
    require(execute_id(transport, credentials["user"], "key_password_totp") != "0", "managed account unexpectedly is root")
    return transport


def wait_match(channel, pattern, label, timeout=15, *, completed=None, diagnostics=None):
    output = b""

    def detail():
        if diagnostics is None:
            return ""
        # Select fixed names only; a terminal transcript may contain secrets.
        matched = [name for name, marker in diagnostics.items() if marker.encode("utf-8") in output]
        return " (signals: " + (", ".join(matched) or "none") + ")"

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if channel.recv_ready():
            output = (output + channel.recv(4096))[-8192:]
            if completed is not None and (exit_match := completed.search(output)) is not None:
                raise IntegrationFailure(f"interactive command exited with status {int(exit_match.group(1))} before {label}{detail()}")
            match = pattern.search(output)
            if match is not None:
                return match
        elif channel.closed:
            break
        time.sleep(0.05)
    raise IntegrationFailure(f"interactive shell did not reach {label}{detail()}")


def wait_marker(channel, marker, label, *, completed=None, diagnostics=None):
    wait_match(channel, re.compile(re.escape(marker.encode("utf-8"))), label, completed=completed, diagnostics=diagnostics)


@dataclass(frozen=True)
class SudoResult:
    status: int | None
    passwords: int
    tokens: int
    ran_as_root: bool
    hints: dict

    @property
    def both_factors(self):
        return self.passwords > 0 and self.tokens > 0

    def detail(self):
        fields = {"exit": self.status, "password_prompts": self.passwords, "token_prompts": self.tokens, **self.hints}
        return " ".join(f"{name}={value}" for name, value in fields.items())


def sudo_result(status, prompts, output):
    # Never return the transcript or an input value. Emit only counts and fixed diagnostic flags.
    lower = output.casefold()
    hints = {
        "pam_auth_error": "pam authentication" in lower or "authentication failure" in lower,
        "incorrect_password": "incorrect password" in lower or "sorry, try again" in lower,
        "missing_tty": "a terminal is required" in lower or "no tty" in lower,
        "no_new_privileges": "no new privileges" in lower or "no_new_privs" in lower,
        "setuid_error": "setuid" in lower or "effective uid is not 0" in lower,
        "account_error": "pam account management" in lower or "account validation" in lower,
        "sudo_denied": "not in the sudoers file" in lower or "not allowed to run sudo" in lower or "not allowed to execute" in lower,
        "old_session": "请关闭连接复用，建立本阶段开始后的新 SSH 连接" in output,
        "unknown_session": "无法确认来自该用户的新 SSH 会话" in output,
        "wrong_sudo_context": "必须在新 SSH 会话中由" in output or "请直接执行向导给出的 sudo vhm access-verify" in output,
    }
    return SudoResult(status, prompts["password"], prompts["token"], bool(re.search(r"(?:^|[\r\n])0[\r\n]", output)), hints)


SUDO_CHALLENGE = re.compile(
    r"(?P<token>\b(?:verification|authentication|one[- ]time)[ \t]+code:)"
    r"|(?P<password>\[sudo\][ \t]+password[ \t]+for[ \t]+[^:\r\n]+:"
    r"|(?:^|[\r\n])[ \t]*(?:[^:\r\n]+'s[ \t]+)?Password:)",
    re.IGNORECASE,
)


def sudo_command(channel, credentials, password_mode="correct", token_mode="correct", login=False, noninteractive=False, username=None, command="/usr/bin/id -u", invalidate=False, password_account=None, token_account=None):
    username = username or credentials["user"]
    password_account = password_account or username
    token_account = token_account or username
    arguments = "-n" if noninteractive else ""
    if login:
        arguments += " -i"
    if invalidate:
        arguments += " -k"
    interactive = login and command is None
    invocation = "sudo -i" if interactive else f"sudo {arguments} -- {command}"
    channel.sendall(f"{invocation}; printf '\\nVHM_SUDO_DONE:%s\\n' \"$?\"\n")
    pending = ""
    output = ""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    prompts = {"password": 0, "token": 0}
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if not channel.recv_ready():
            if channel.closed:
                raise IntegrationFailure("sudo shell closed unexpectedly: " + sudo_result(None, prompts, output).detail())
            time.sleep(0.05)
            continue
        received = decoder.decode(channel.recv(4096))
        pending += received
        output += received
        result = re.search(r"VHM_SUDO_DONE:([0-9]+)[\r\n]", pending)
        if result:
            return sudo_result(int(result.group(1)), prompts, output)
        if interactive and re.search(r"# $", pending):
            channel.sendall("unset HISTFILE; PS1=''; stty -echo; printf '\\nVHM_ROOT:%s\\n' \"$EUID\"\n")
            wait_marker(channel, "\r\nVHM_ROOT:0\r\n", "sudo -i root shell")
            return sudo_result(0, prompts, output)
        while True:
            challenge = SUDO_CHALLENGE.search(pending)
            if challenge is None:
                break
            pending = pending[challenge.end() :]
            require(not noninteractive, "noninteractive sudo asked for a secret")
            if challenge.lastgroup == "token":
                prompts["token"] += 1
                value = (
                    "" if token_mode == "missing"
                    else totp(credentials, username) if token_mode == "login"
                    else totp(credentials, token_account, token_mode)
                )
            else:
                prompts["password"] += 1
                password = credentials["accounts"][password_account]["password"]
                value = (
                    password if password_mode == "correct"
                    else "" if password_mode == "missing"
                    else credentials["accounts"][username]["password"] if password_mode == "login"
                    else password + "!"
                )
            require(sum(prompts.values()) <= 12, "sudo repeated too many challenges")
            channel.sendall(value + "\n")
    raise IntegrationFailure("sudo conversation timed out: " + sudo_result(None, prompts, output).detail())


@contextmanager
def sudo_shell(transport):
    channel = transport.open_session(timeout=10)
    try:
        channel.get_pty(term="dumb", width=120, height=25)
        channel.exec_command("exec /bin/bash --noprofile --norc")
        channel.sendall("unset HISTFILE; export LC_ALL=C; PS1=''; stty -echo; printf '\\nVHM_SHELL_READY\\n'\n")
        wait_marker(channel, "\r\nVHM_SHELL_READY\r\n", "SSH test shell readiness")
        yield channel
    finally:
        channel.close()


def sudo_checks(credentials, transport):
    with sudo_shell(transport) as channel:
        for login in (False, False, True):
            result = sudo_command(channel, credentials, login=login)
            require(result.status == 0 and result.ran_as_root, "sudo did not run as root: " + result.detail())
            require(result.both_factors, "sudo skipped reauthentication: " + result.detail())
        result = sudo_command(channel, credentials, noninteractive=True)
        require(result.status != 0, "sudo reused cached or passwordless authorization: " + result.detail())
        for password_mode, token_mode in (
            ("wrong", "correct"), ("correct", "wrong"),
            ("missing", "correct"), ("correct", "missing"),
        ):
            result = sudo_command(channel, credentials, password_mode, token_mode)
            require(result.status != 0, "sudo accepted an incomplete or incorrect factor: " + result.detail())


def original_sudo_check(credentials, username):
    transport, _prompts = profile_login(credentials, username, "password")
    require(transport is not None, "unmanaged password SSH login was rejected")
    try:
        with sudo_shell(transport) as channel:
            channel.sendall("sudo -k; printf '\\nVHM_SUDO_RESET\\n'\n")
            wait_marker(channel, "\r\nVHM_SUDO_RESET\r\n", "sudo cache reset")
            result = sudo_command(channel, credentials, username=username)
            require(result.status == 0 and result.ran_as_root, "unmanaged sudo did not run as root: " + result.detail())
            require(result.passwords > 0 and result.tokens == 0, "sudo altered another administrator's authentication: " + result.detail())
    finally:
        transport.close()


def ssh_login_checks(credentials):
    command = "/usr/local/bin/vhm test-ssh-login"
    console = subprocess.run([*command.split(), "未识别"], capture_output=True, check=False, timeout=10)
    require(console.returncode == 0, "console was reported as an SSH login")

    root, _prompts = profile_login(credentials, "root", "key")
    require(root is not None, "root SSH login failed before identity check")
    try:
        channel = root.open_session(timeout=10)
        try:
            channel.exec_command(command + " root")
            require(channel.recv_exit_status() == 0, "root SSH login identity was not preserved")
        finally:
            channel.close()
    finally:
        root.close()

    username = credentials["other"]
    ordinary, _prompts = profile_login(credentials, username, "password")
    require(ordinary is not None, "ordinary SSH login failed before identity check")
    try:
        with sudo_shell(ordinary) as channel:
            result = sudo_command(channel, credentials, username=username, command=f"{command} '普通用户 {username}'")
            require(result.status == 0 and result.passwords > 0,
                    "sudo did not preserve the original SSH login identity: " + result.detail())
    finally:
        ordinary.close()
    rootless_ssh_login_check(credentials, username, command)


def rootless_ssh_login_check(credentials, username, command):
    import pwd

    account = pwd.getpwnam(username)
    with tempfile.TemporaryDirectory(prefix="vhm-rootless-", dir=account.pw_dir) as directory:
        path = Path(directory)
        os.chown(path, account.pw_uid, account.pw_gid)
        private_key = paramiko.RSAKey.from_private_key_file(str(Path(credentials["work"]) / "managed.key"))
        host_key = paramiko.RSAKey.generate(2048)
        host_key.write_private_key_file(str(path / "hostkey"))
        write_private(path / "authorized_keys", f"{private_key.get_name()} {private_key.get_base64()}\n")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        write_private(path / "sshd_config", "\n".join((
            f"Port {port}", "ListenAddress 127.0.0.1", f"HostKey {path / 'hostkey'}",
            f"PidFile {path / 'sshd.pid'}", "UsePAM no", "PubkeyAuthentication yes",
            "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "AuthenticationMethods publickey", f"AuthorizedKeysFile {path / 'authorized_keys'}",
            f"AllowUsers {username}", "StrictModes yes", "UseDNS no", "PrintMotd no", "LogLevel ERROR", "",
        )))
        for child in path.iterdir():
            child.chmod(0o600)
            os.chown(child, account.pw_uid, account.pw_gid)
        daemon = subprocess.Popen(
            ["/usr/sbin/sshd", "-D", "-e", "-f", str(path / "sshd_config")],
            user=account.pw_uid, group=account.pw_gid, extra_groups=[],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        transport = None
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                require(daemon.poll() is None, "rootless SSH fixture exited before accepting a connection")
                try:
                    connection = socket.create_connection(("127.0.0.1", port), timeout=1)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise IntegrationFailure("rootless SSH fixture did not start")
            transport = paramiko.Transport(connection)
            transport.banner_timeout = 10
            transport.auth_timeout = 10
            transport.start_client(timeout=10)
            require(transport.get_remote_server_key() == host_key, "rootless SSH host key did not match its fixture")
            transport.auth_publickey(username, private_key)
            require(transport.is_authenticated(), "rootless publickey SSH fixture did not authenticate")
            with sudo_shell(transport) as channel:
                result = sudo_command(channel, credentials, username=username, command=f"{command} 未识别")
                require(result.status == 0 and result.passwords > 0,
                        "rootless user-owned SSH daemon was accepted as a trusted login: " + result.detail())
        finally:
            if transport is not None:
                transport.close()
            daemon.terminate()
            try:
                daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=10)


CREATE_DONE = re.compile(rb"\r\nVHM_CREATE_DONE:([0-9]+)\r\n")
CREATE_DIAGNOSTICS = {
    "cancelled": "已取消",
    "unsafe_home_or_shell": "不符合创建要求",
    "missing_tty": "创建用户需要交互终端",
    "useradd_failed": "系统未确认创建",
    "account_or_group_check_failed": "未通过普通账号或独立用户组校验",
    "unexpected_sudo": "现有 sudo 规则允许该用户使用 sudo",
    "passwd_started": "请按系统提示为",
    "password_unconfirmed": "未确认可用密码",
}
USER_TYPE_PROMPT = "选择要配置的用户类型: "
USERNAME_PROMPT = "普通用户名（不存在时可选择创建）: "
CONFIRM_PROMPT = "输入 yes 继续（其他输入均取消）: "
USER_MENU_PROMPT = "请选择："


def select_ordinary_user(channel, username, label, completed):
    wait_marker(channel, USER_TYPE_PROMPT, f"{label}: user type selection", completed=completed)
    channel.sendall("2\n")
    wait_marker(channel, USERNAME_PROMPT, f"{label}: username entry", completed=completed)
    channel.sendall(username + "\n")


def created_account_state(username):
    from pwd import getpwnam

    try:
        getpwnam(username)
    except KeyError:
        return "account_exists=False has_password=False"
    try:
        result = subprocess.run(["passwd", "-S", username], capture_output=True, check=False, timeout=5,
                                env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return "account_exists=True has_password=unknown"
    fields = result.stdout.split()
    has_password = str(fields[1] == b"P") if result.returncode == 0 and len(fields) >= 2 else "unknown"
    return f"account_exists=True has_password={has_password}"


def create_user_checks(credentials):
    from pwd import getpwnam

    username = "vhmcreated"
    password = secrets.token_urlsafe(24)
    root, _prompts = profile_login(credentials, "root", "key")
    require(root is not None, "root SSH login failed before account creation")
    try:
        with sudo_shell(root) as channel:
            channel.sendall("/usr/local/bin/vhm test-create-user; printf '\\nVHM_CREATE_DONE:%s\\n' \"$?\"\n")
            wait_marker(channel, USER_MENU_PROMPT, "SSH goal menu", completed=CREATE_DONE)
            channel.sendall("2\n")
            select_ordinary_user(channel, username, "create user", CREATE_DONE)
            wait_marker(channel, CONFIRM_PROMPT, "account creation confirmation", completed=CREATE_DONE, diagnostics=CREATE_DIAGNOSTICS)
            channel.sendall("yes\n")
            wait_marker(channel, "New password:", "new account password entry", completed=CREATE_DONE, diagnostics=CREATE_DIAGNOSTICS)
            channel.sendall(password + "\n")
            wait_marker(channel, "Retype new password:", "new account password confirmation", completed=CREATE_DONE, diagnostics=CREATE_DIAGNOSTICS)
            channel.sendall(password + "\n")
            wait_marker(channel, USER_MENU_PROMPT, "created account menu", completed=CREATE_DONE, diagnostics=CREATE_DIAGNOSTICS)
            channel.sendall("0\n")
            status = int(wait_match(channel, CREATE_DONE, "account creation result").group(1))
            require(status == 0, f"account creation command exited with status {status}")
    except IntegrationFailure as error:
        raise IntegrationFailure(f"{error}; {created_account_state(username)}") from None
    finally:
        root.close()

    account = getpwnam(username)
    home = Path(account.pw_dir)
    require(1000 <= account.pw_uid < 65534 and account.pw_shell == "/bin/bash", "created account is not a normal login user")
    require(home == Path("/home") / username and home.is_dir() and not home.is_symlink() and home.stat().st_uid == account.pw_uid,
            "created account does not own its home directory")
    groups = subprocess.run(["id", "-Gn", "--", username], capture_output=True, text=True, check=False, timeout=10)
    require(groups.returncode == 0 and groups.stdout.split() == [username], "created account has unexpected group membership")

    credentials["accounts"][username] = {"password": password}
    ordinary, _prompts = profile_login(credentials, username, "password")
    require(ordinary is not None, "created account could not log in with its configured password")
    try:
        require(execute_id(ordinary, username, "password") == str(account.pw_uid), "created account logged in with an unexpected UID")
        with sudo_shell(ordinary) as channel:
            result = sudo_command(channel, credentials, username=username)
            require(result.status != 0 and result.hints["sudo_denied"], "created account was not denied sudo authorization: " + result.detail())
    finally:
        ordinary.close()

    local_admin_checks(credentials, username)


MENU_DONE = re.compile(rb"\r\nVHM_MENU_DONE:([0-9]+)\r\n")
ROOT_PHASE = re.compile(
    rb"sudo -k /usr/local/bin/vhm access-verify ([0-9]{8}-[0-9]{6}-[0-9]+) (login|final)\r?\n.*?"
    + re.escape("新窗口验证完成后输入 yes（其他输入回滚）: ".encode("utf-8")),
    re.DOTALL,
)
SU_PHASE = re.compile(
    rb"su --pty - ([a-z_][a-z0-9_-]*) -c '((?:sudo -k )?/usr/local/bin/vhm access-verify ([0-9]{8}-[0-9]{6}-[0-9]+) (login|final))'\r?\n.*?"
    + re.escape("新窗口验证完成后输入 yes（其他输入回滚）: ".encode("utf-8")),
    re.DOTALL,
)


def menu_action(channel, command, username, action):
    label = {7: "sudo grant", 8: "root SSH switch"}[action]
    if action == 7:
        command = f"/usr/local/bin/vhm test-sudo-grant {shlex.quote(username)}"
    else:
        command += " " + shlex.quote(username)
    channel.sendall(f"{command}; printf '\\nVHM_MENU_DONE:%s\\n' \"$?\"\n")
    wait_marker(channel, CONFIRM_PROMPT, f"{label}: confirmation", completed=MENU_DONE)


def menu_done(channel, label, timeout=15):
    return int(wait_match(channel, MENU_DONE, label, timeout).group(1))


@contextmanager
def password_shell(credentials, username):
    transport, _prompts = profile_login(credentials, username, "password")
    require(transport is not None, "ordinary SSH password login was rejected")
    try:
        with sudo_shell(transport) as channel:
            yield channel
    finally:
        transport.close()


def pam_snapshot():
    return {path.name: path.read_bytes() for path in Path("/etc/pam.d").iterdir() if path.is_file()}


def local_admin_checks(credentials, username):
    pam = pam_snapshot()
    ssh_config = Path("/etc/ssh/sshd_config")
    original_ssh = ssh_config.read_bytes()
    grant = Path("/etc/sudoers.d") / f"90-vhm-admin-{username}"
    require(not grant.exists(), "sudo authorization existed before [7]")

    root, _prompts = profile_login(credentials, "root", "key")
    require(root is not None, "root SSH login failed before administrator workflows")
    try:
        with sudo_shell(root) as channel:
            for answer in ("no", "yes"):
                menu_action(channel, "/usr/local/bin/vhm test-create-user", username, 7)
                require(not grant.exists(), "sudo authorization was written before confirmation")
                channel.sendall(answer + "\n")
                status = menu_done(channel, "sudo grant result")
                if answer == "no":
                    require(not grant.exists(), "cancelled sudo grant still wrote authorization")
                else:
                    require(status == 0 and grant.is_file(), "confirmed sudo grant did not write authorization")

            info = grant.stat()
            require((info.st_uid, info.st_gid, info.st_mode & 0o777) == (0, 0, 0o440), "sudo grant is not root-owned 0440")
            quiet_run(["visudo", "--check"])
            groups = subprocess.check_output(["id", "-Gn", "--", username], text=True, timeout=10).split()
            require(groups == [username], "sudo grant changed account groups")
            require(pam_snapshot() == pam and ssh_config.read_bytes() == original_ssh, "sudo grant changed PAM or SSH")
            with password_shell(credentials, username) as ordinary:
                refused = sudo_command(ordinary, credentials, username=username, noninteractive=True, invalidate=True)
                require(refused.status != 0, "new sudo authorization did not require a password")
                result = sudo_command(ordinary, credentials, username=username, invalidate=True)
                require(result.status == 0 and result.ran_as_root and result.passwords > 0 and result.tokens == 0,
                        "new authorization did not use existing sudo password policy: " + result.detail())
            print("PASS access-auth sudo-grant")

            root_switch_checks(credentials, channel, username, ssh_config, original_ssh, grant)
    finally:
        root.close()


def root_phase(channel, phase):
    match = wait_match(channel, ROOT_PHASE, f"root SSH switch {phase} prompt", timeout=20, completed=MENU_DONE)
    require(match.group(2).decode("ascii") == phase, "root SSH switch requested an unexpected verification phase")
    return match.group(1).decode("ascii")


def root_switch_verify(credentials, username, record, phase):
    marker = record / f"access-verified-{phase}"
    require(not marker.exists(), "root SSH verification was recorded before the new login")
    time.sleep(0.05)
    with password_shell(credentials, username) as ordinary:
        command = f"/usr/local/bin/vhm access-verify {record.name} {phase}"
        result = sudo_command(ordinary, credentials, username=username, command=command, invalidate=True)
        require(result.status == 0 and result.passwords > 0 and result.tokens == 0 and marker.is_file(),
                f"root SSH switch {phase} failed real sudo verification: " + result.detail())


def root_switch_checks(credentials, control, username, ssh_config, original_ssh, grant):
    changes = Path(credentials["work"]) / "state" / "changes"
    original_pam = pam_snapshot()
    original_grant = grant.read_bytes()
    for scenario, seconds in (("unverified", 90), ("timeout", 20), ("confirmed", 90)):
        menu_action(control, f"/usr/local/bin/vhm test-root-switch {seconds}", username, 8)
        control.sendall("yes\n")
        change = root_phase(control, "login")
        record = changes / change
        legacy_login(credentials, "root", True)
        if scenario != "unverified":
            root_switch_verify(credentials, username, record, "login")
        control.sendall("yes\n")

        if scenario != "unverified":
            wait_marker(control, "输入 yes 确认关闭 root SSH，其他输入取消：", "root cutover confirmation", completed=MENU_DONE)
            control.sendall("yes\n")
            require(root_phase(control, "final") == change, "root SSH switch changed transaction between phases")
            require(pam_snapshot() == original_pam and grant.read_bytes() == original_grant,
                    "root SSH switch changed PAM or sudo policy during the transition")
            legacy_login(credentials, "root", False)
            legacy_login(credentials, "root", False, password=True)
            if scenario == "confirmed":
                root_switch_verify(credentials, username, record, "final")
                control.sendall("yes\n")

        status = menu_done(control, f"root SSH switch {scenario} result", timeout=seconds + 15)
        if scenario == "confirmed":
            require(status == 0 and (record / "status").read_text().strip() == "confirmed",
                    "root SSH switch was not saved after both verifications")
            legacy_login(credentials, "root", False)
            control.sendall(f"/usr/local/bin/vhm test-root-rollback {change}; printf '\\nVHM_MENU_DONE:%s\\n' \"$?\"\n")
            require(menu_done(control, "root SSH switch cleanup") == 0, "confirmed root SSH switch could not be rolled back")
        require((record / "status").read_text().strip() == "rolled_back" and ssh_config.read_bytes() == original_ssh,
                f"root SSH switch {scenario} did not restore configuration")
        require(pam_snapshot() == original_pam and grant.read_bytes() == original_grant,
                "root SSH rollback changed PAM or sudo policy")
        legacy_login(credentials, "root", True)
        print(f"PASS access-auth root-switch-{scenario}")


def admin_shell_verify(stack, credentials, record, phase, mode, menu=False):
    marker = record / f"access-verified-{phase}"
    require(not marker.exists(), "administrator shell verification recorded before login")
    time.sleep(0.05)
    transport = positive_login(credentials)
    stack.callback(transport.close)
    channel = stack.enter_context(sudo_shell(transport))
    result = sudo_command(channel, credentials, login=True, command=None, token_account="sudo",
                          password_account="root" if mode == "root_totp" else credentials["user"])
    require(result.status == 0 and result.passwords > 0 and (result.tokens > 0) == (mode != "user_password"),
            "interactive sudo -i missed a required challenge: " + result.detail())
    require(not marker.exists(), "entering a root shell alone confirmed the phase")
    if menu:
        begin_menu(channel, "VHM_AUTO_UPDATE_CHECKED=1 /usr/local/bin/vhm")
        wait_marker(channel, "请选择：", "administrator main menu", completed=MENU_DONE)
        channel.sendall("08\n")
        wait_marker(channel, "[5] 验证本次 SSH 登录和 sudo -i", "administrator verification menu", completed=MENU_DONE)
        channel.sendall("5\n")
        wait_marker(channel, "请回到原窗口输入 yes。", "verified administrator menu", completed=MENU_DONE)
        channel.sendall("0\n0\n")
    else:
        begin_menu(channel, "/usr/local/bin/vhm access-verify")
    require(menu_done(channel, "administrator sudo -i verification") == 0 and marker.is_file(),
            f"administrator {phase} sudo -i verification failed")
    check_admin_marker(record, marker)
    return channel


def admin_wizard_verify(credentials, record, phase, mode):
    marker = record / f"access-verified-{phase}"
    require(not marker.exists(), "administrator verification was recorded before the new login")
    time.sleep(0.05)
    transport = positive_login(credentials)
    try:
        with sudo_shell(transport) as channel:
            options = {"token_account": "sudo"}
            if mode == "root_totp":
                options["password_account"] = "root"
            result = sudo_command(channel, credentials, invalidate=True,
                                  command=f"/usr/local/bin/vhm access-verify {record.name} {phase}", **options)
            require(result.status == 0 and result.passwords > 0 and
                    (result.tokens > 0) == (mode != "user_password") and marker.is_file(),
                    f"administrator {phase} real SSH and sudo verification failed: " + result.detail())
    finally:
        transport.close()
    check_admin_marker(record, marker)


def check_admin_marker(record, marker):
    content = marker.read_text().strip()
    cutoff = int((record / "access-cutoff").read_text())
    require(re.fullmatch(r"[0-9]+:[0-9]+", content) and int(content.split(":", 1)[1]) > cutoff,
            "administrator verification did not originate from a fresh SSH connection")
    info = marker.stat()
    require(info.st_uid == 0 and info.st_mode & 0o777 == 0o600,
            "administrator verification marker is not root-private")


def admin_wizard_checks(credentials):
    changes = Path(credentials["work"]) / "state" / "changes"
    ssh_config = Path("/etc/ssh/sshd_config")
    original_ssh = ssh_config.read_bytes()
    original_pam = pam_snapshot()
    sudoers = Path("/etc/sudoers.d")
    original_sudoers = {path.name: path.read_bytes() for path in sudoers.iterdir() if path.is_file()}
    shells = set(Path("/etc/shells").read_text().splitlines())
    users = []
    for entry in Path("/etc/passwd").read_text().splitlines():
        fields = entry.split(":")
        if (len(fields) == 7 and 1000 <= int(fields[2]) < 65534 and
                fields[5].startswith("/") and fields[6] in shells):
            users.append(fields[0])
    choice = users.index(credentials["user"]) + 1
    root, _prompts = profile_login(credentials, "root", "key")
    require(root is not None, "root SSH failed before the administrator wizard")
    try:
        with sudo_shell(root) as control:
            scenarios = [("unverified", "root_totp", 180), ("declined-cutover", "root_totp", 180),
                         ("timeout", "root_totp", 60), ("confirmed", "root_totp", 180),
                         ("confirmed", "user_totp", 180), ("confirmed", "user_password", 180)]
            for scenario, mode, seconds in scenarios:
                control.sendall(f"/usr/local/bin/vhm test-admin-wizard {seconds}; printf '\\nVHM_MENU_DONE:%s\\n' \"$?\"\n")
                wait_marker(control, "请选择管理员用户 [1]：", "administrator selection", completed=MENU_DONE)
                control.sendall(f"{choice}\n")
                wait_marker(control, "请选择 [1]：", "administrator SSH factors", completed=MENU_DONE)
                control.sendall("\n")
                wait_marker(control, "请选择 [1]：", "administrator sudo factors", completed=MENU_DONE)
                control.sendall({"root_totp": "1\n", "user_totp": "2\n", "user_password": "3\n"}[mode])
                wait_marker(control, CONFIRM_PROMPT, "administrator execution confirmation", completed=MENU_DONE)
                require(ssh_config.read_bytes() == original_ssh and pam_snapshot() == original_pam,
                        "administrator wizard changed SSH or PAM before confirmation")
                control.sendall("yes\n")
                change = root_phase(control, "login")
                record = changes / change
                require((record / "access-kind").read_text().strip() == "admin" and
                        (record / "access-sudo-mode").read_text().strip() == mode,
                        "administrator wizard recorded the wrong migration or sudo mode")
                legacy_login(credentials, "root", True)
                legacy_login(credentials, "root", True, password=True)
                with ExitStack() as sessions:
                    if scenario == "confirmed":
                        first = admin_shell_verify(sessions, credentials, record, "login", mode)
                    elif scenario != "unverified":
                        admin_wizard_verify(credentials, record, "login", mode)
                    control.sendall("yes\n")
                    if scenario != "unverified":
                        wait_marker(control, "输入 yes 确认关闭 root SSH，其他输入取消：", "administrator cutover confirmation", completed=MENU_DONE)
                        legacy_login(credentials, "root", True)
                        control.sendall("no\n" if scenario == "declined-cutover" else "yes\n")
                        if scenario != "declined-cutover":
                            require(root_phase(control, "final") == change,
                                    "administrator wizard changed transaction between verification phases")
                            managed_sudo_mode_checks(credentials, mode, final=True)
                            if scenario == "confirmed":
                                begin_menu(first, "/usr/local/bin/vhm access-verify")
                                require(menu_done(first, "reused root shell") != 0 and not (record / "access-verified-final").exists(),
                                        "first-phase sudo -i shell verified the final phase")
                                admin_shell_verify(sessions, credentials, record, "final", mode, menu=True)
                                control.sendall("yes\n")
                status = menu_done(control, f"administrator {mode} {scenario} result", timeout=seconds + 15)
                if scenario == "confirmed":
                    require(status == 0 and (record / "status").read_text().strip() == "confirmed",
                            "administrator wizard did not commit both verified phases")
                    managed_sudo_mode_checks(credentials, mode, final=True)
                    if mode == "root_totp":
                        password_menu_check(credentials, control, "root", "lock", expected=False)
                        for purpose in ("ssh", "sudo"):
                            totp_rebind_check(credentials, control, purpose, mode)
                    control.sendall(f"/usr/local/bin/vhm test-root-rollback {change}; printf '\\nVHM_MENU_DONE:%s\\n' \"$?\"\n")
                    require(menu_done(control, "administrator wizard rollback") == 0,
                            "confirmed administrator migration could not be rolled back")
                else:
                    require(status != 0, "unverified, cancelled or expired wizard reported success")
                require((record / "status").read_text().strip() == "rolled_back" and
                        ssh_config.read_bytes() == original_ssh and pam_snapshot() == original_pam,
                        "administrator wizard failed to restore SSH and PAM")
                require({path.name: path.read_bytes() for path in sudoers.iterdir() if path.is_file()} == original_sudoers,
                        "administrator wizard failed to restore the original sudo policy")
                legacy_login(credentials, "root", True)
                legacy_login(credentials, credentials["other"], True)
                print(f"PASS access-auth admin-wizard-{mode}-{scenario}", flush=True)
    finally:
        root.close()


def begin_menu(channel, command):
    channel.sendall(f"{command}; printf '\\nVHM_MENU_DONE:%s\\n' \"$?\"\n")


def choose_object_user(channel, username):
    wait_marker(channel, USER_TYPE_PROMPT, "object user selection", completed=MENU_DONE)
    channel.sendall("1\n" if username == "root" else "2\n")
    if username != "root":
        wait_marker(channel, "已有普通用户名: ", "object username", completed=MENU_DONE)
        channel.sendall(username + "\n")


def password_menu_check(credentials, control, username, action, expected=True):
    begin_menu(control, "/usr/local/bin/vhm test-password-menu")
    choose_object_user(control, username)
    wait_marker(control, USER_MENU_PROMPT, "password action", completed=MENU_DONE)
    control.sendall({"change": "1\n", "lock": "2\n", "unlock": "3\n"}[action])
    if not expected:
        require(menu_done(control, "password protection") != 0, "password protection accepted an unsafe action")
        require(subprocess.check_output(["passwd", "-S", username], text=True).split()[1] == "P",
                "password protection changed the account state")
        return
    wait_marker(control, CONFIRM_PROMPT, "password confirmation", completed=MENU_DONE)
    control.sendall("yes\n")
    if action == "change":
        new_password = secrets.token_urlsafe(24)
        wait_marker(control, "New password:", "new password", completed=MENU_DONE)
        control.sendall(new_password + "\n")
        wait_marker(control, "Retype new password:", "new password confirmation", completed=MENU_DONE)
        control.sendall(new_password + "\n")
    require(menu_done(control, "password operation") == 0, "password menu operation failed")
    if action == "change":
        credentials["accounts"][username]["password"] = new_password
    require(subprocess.check_output(["passwd", "-S", username], text=True).split()[1] ==
            ("L" if action == "lock" else "P"), "password menu reported an incorrect account state")
    changes = Path(credentials["work"]) / "state" / "changes"
    records = [record for record in changes.iterdir() if (record / "irreversible").is_file()]
    require(records, "password operation lacks an irreversible record")


def key_menu_open(control, username, *, credentials=None):
    command = "/usr/local/bin/vhm test-keys-menu"
    if credentials is not None:
        command = "sudo -k " + command
    begin_menu(control, command)
    if credentials is not None:
        wait_match(control, re.compile(rb"\[sudo\] password for [^:\r\n]+:"),
                   "key management sudo", completed=MENU_DONE)
        control.sendall(credentials["accounts"][username]["password"] + "\n")
    choose_object_user(control, username)
    wait_marker(control, USER_MENU_PROMPT, "key management menu", completed=MENU_DONE)


def key_menu_delete(control, index, *, refused=False):
    control.sendall("2\n")
    wait_marker(control, "输入要删除的序号: ", "key deletion selection", completed=MENU_DONE)
    control.sendall(f"{index}\n")
    if not refused:
        wait_marker(control, CONFIRM_PROMPT, "key deletion confirmation", completed=MENU_DONE)
        control.sendall("yes\n")
    wait_marker(control, USER_MENU_PROMPT, "key management return", completed=MENU_DONE)


def key_menu_close(control):
    control.sendall("0\n")
    require(menu_done(control, "key management completion") == 0, "key menu failed to return")


def object_checks(credentials):
    root, _prompts = profile_login(credentials, "root", "key")
    require(root is not None, "root SSH failed before object management")
    try:
        with sudo_shell(root) as control:
            for username in ("root", credentials["key_user"]):
                original = credentials["accounts"][username]["password"]
                password_menu_check(credentials, control, username, "change")
                legacy_login(credentials, username, True, password=True)
                changed = credentials["accounts"][username]["password"]
                credentials["accounts"][username]["password"] = original
                legacy_login(credentials, username, False, password=True)
                credentials["accounts"][username]["password"] = changed
                password_menu_check(credentials, control, username, "lock")
                legacy_login(credentials, username, False, password=True)
                password_menu_check(credentials, control, username, "unlock")
                legacy_login(credentials, username, True, password=True)
                quiet_run(["chpasswd"], username + ":" + original + "\n")
                credentials["accounts"][username]["password"] = original
                print(f"PASS access-auth password-change-lock-unlock-{username}", flush=True)
            key = paramiko.RSAKey.generate(2048)
            replacement = Path(credentials["work"]) / "replacement.key"
            key.write_private_key_file(str(replacement))
            replacement.chmod(0o600)
            public = f"{key.get_name()} {key.get_base64()}"
            changes = Path(credentials["work"]) / "state" / "changes"
            for username in ("root", credentials["user"]):
                target = Path("/root/.ssh/authorized_keys") if username == "root" else Path("/etc/ssh/vhm-authorized-keys") / username
                before = target.read_bytes()
                key_menu_open(control, username)
                key_menu_delete(control, 1, refused=True)
                require(target.read_bytes() == before, "sole-key protection changed the key file")
                existing = set(changes.iterdir())
                control.sendall("1\n")
                wait_marker(control, "请粘贴一行公钥", "public key input", completed=MENU_DONE)
                control.sendall(public + "\n")
                wait_marker(control, CONFIRM_PROMPT, "public key confirmation", completed=MENU_DONE)
                control.sendall("yes\n")
                wait_marker(control, USER_MENU_PROMPT, "key addition return", completed=MENU_DONE)
                added = set(changes.iterdir()) - existing
                require(len(added) == 1 and key.get_base64() in target.read_text(), "key addition was not recorded")
                info = target.stat()
                require(info.st_uid == 0 and info.st_mode & 0o777 == (0o600 if username == "root" else 0o644),
                        "key addition changed required ownership or mode")
                mode = "key" if username == "root" else "key_password"
                expect_profile(credentials, username, mode, key_mode="replacement")
                if username == "root":
                    key_menu_delete(control, 1, refused=True)
                    require(key.get_base64() in target.read_text(), "current root key protection failed")
                else:
                    key_menu_close(control)
                    ordinary, _prompts = profile_login(credentials, username, mode)
                    require(ordinary is not None, "ordinary key SSH failed")
                    try:
                        with sudo_shell(ordinary) as ordinary_control:
                            key_menu_open(ordinary_control, username, credentials=credentials)
                            key_menu_delete(ordinary_control, 1, refused=True)
                            key_menu_close(ordinary_control)
                    finally:
                        ordinary.close()
                    require(target.read_bytes().startswith(before), "current ordinary key protection failed")
                    key_menu_open(control, username)
                existing = set(changes.iterdir())
                key_menu_delete(control, 2)
                deleted = set(changes.iterdir()) - existing
                require(len(deleted) == 1 and key.get_base64() not in target.read_text(), "key deletion was not recorded")
                key_menu_close(control)
                reject_profile(credentials, username, mode, key_mode="replacement")
                for record in (deleted.pop(), added.pop()):
                    begin_menu(control, f"/usr/local/bin/vhm test-root-rollback {record.name}")
                    require(menu_done(control, "key rollback") == 0, "key record could not be rolled back")
                    if key.get_base64() in target.read_text():
                        expect_profile(credentials, username, mode, key_mode="replacement")
                require(target.read_bytes() == before, "key rollback failed to restore the original file")
                print(f"PASS access-auth key-add-delete-login-guards-rollback-{username}", flush=True)
    finally:
        root.close()


def totp_rebind_check(credentials, control, purpose, mode=None):
    account = "sudo" if purpose == "sudo" else "root" if purpose == "legacy" else credentials["user"]
    secret = Path("/root/.google_authenticator") if purpose == "legacy" else Path("/etc/security/vhm-access") / ("root/sudo-totp" if purpose == "sudo" else f"{account}/totp")
    before = secret.read_bytes()
    original = credentials["accounts"][account].copy()
    changes = Path(credentials["work"]) / "state" / "changes"
    existing = set(changes.iterdir())
    begin_menu(control, f"/usr/local/bin/vhm test-totp-rebind {purpose}")
    wait_marker(control, CONFIRM_PROMPT, "TOTP rebind confirmation", completed=MENU_DONE)
    control.sendall("yes\n")
    seed_prompt = re.compile(rb"secret=([A-Z2-7]+).*?" + re.escape("输入验证器上显示的 6 位动态口令: ".encode()), re.DOTALL)
    match = wait_match(control, seed_prompt, "new authenticator verification", completed=MENU_DONE)
    credentials["accounts"][account]["seed"] = match.group(1).decode("ascii")
    control.sendall(totp(credentials, account) + "\n")
    wait_marker(control, "已保存应急码？按 Enter 继续 ", "recovery code acknowledgement", completed=MENU_DONE)
    control.sendall("\n")
    if mode is not None:
        record = changes / root_phase(control, "final")
        admin_wizard_verify(credentials, record, "final", mode)
    else:
        wait_marker(control, "新窗口登录成功了吗？输入 yes 保留: ", "new TOTP login confirmation", completed=MENU_DONE)
        expect_profile(credentials, "root", "key_totp")
    control.sendall("yes\n")
    require(menu_done(control, "TOTP rebind") == 0, "TOTP rebind did not complete")
    records = set(changes.iterdir()) - existing
    require(len(records) == 1 and secret.read_bytes() != before, "TOTP rebind did not record a new secret")
    record = records.pop()
    recovery = re.findall(r"(?m)^[0-9]{8}$", secret.read_text())
    require(len(recovery) == 5, "TOTP rebind did not generate five recovery codes")
    credentials["accounts"][account]["recovery"] = recovery[0]
    if purpose == "sudo":
        transport = positive_login(credentials)
        try:
            with sudo_shell(transport) as ordinary:
                result = sudo_command(ordinary, credentials, password_account="root", token_account="sudo", token_mode="recovery")
                require(result.status == 0 and result.ran_as_root and result.both_factors,
                        "sudo recovery code did not authenticate: " + result.detail())
        finally:
            transport.close()
    else:
        expect_profile(credentials, account, "key_totp" if purpose == "legacy" else "key_password_totp", token_mode="recovery")
    require(recovery[0] not in secret.read_text().splitlines(), "used recovery code remained available")
    begin_menu(control, f"/usr/local/bin/vhm test-root-rollback {record.name}")
    require(menu_done(control, "TOTP rollback") == 0, "TOTP rebind rollback failed")
    require(secret.read_bytes() == before, "TOTP rollback did not restore the old authenticator")
    credentials["accounts"][account] = original
    print(f"PASS access-auth totp-rebind-recovery-rollback-{purpose}", flush=True)


def legacy_totp_checks(credentials):
    root, _prompts = profile_login(credentials, "root", "key_totp")
    require(root is not None, "legacy root TOTP login failed")
    try:
        with sudo_shell(root) as control:
            totp_rebind_check(credentials, control, "legacy")
            expect_profile(credentials, "root", "key_totp")
    finally:
        root.close()


def su_command(channel, credentials, target, command="/usr/bin/id -u", password_mode="correct", login=True):
    login_option = "- " if login else ""
    channel.sendall(f"su --pty {login_option}{target} -c {shlex.quote(command)}; printf '\\nVHM_SU_DONE:%s\\n' \"$?\"\n")
    pending = ""
    output = ""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    prompts = {"password": 0, "token": 0}
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if not channel.recv_ready():
            require(not channel.closed, "su shell closed unexpectedly")
            time.sleep(0.05)
            continue
        received = decoder.decode(channel.recv(4096))
        pending += received
        output += received
        result = re.search(r"VHM_SU_DONE:([0-9]+)[\r\n]", pending)
        if result:
            return sudo_result(int(result.group(1)), prompts, output)
        while True:
            challenge = SUDO_CHALLENGE.search(pending)
            if challenge is None:
                break
            pending = pending[challenge.end():]
            require(challenge.lastgroup == "password", "su unexpectedly changed the target account's TOTP policy")
            prompts["password"] += 1
            require(prompts["password"] <= 6, "su repeated too many password challenges")
            password = credentials["accounts"][target]["password"]
            if password_mode == "login":
                password = credentials["accounts"][credentials["key_user"]]["password"]
            elif password_mode == "wrong":
                password += "!"
            elif password_mode == "missing":
                password = ""
            channel.sendall(password + "\n")
    raise IntegrationFailure("su conversation timed out: " + sudo_result(None, prompts, output).detail())


@contextmanager
def su_login_shell(credentials):
    username = credentials["key_user"]
    transport, prompts = profile_login(credentials, username, "key_password_totp")
    require(transport is not None, "non-sudo account's three-factor SSH login was rejected")
    try:
        require(prompts["password"] > 0 and prompts["token"] > 0, "non-sudo SSH skipped an authentication factor")
        require(execute_id(transport, username, "key_password_totp") != "0", "SSH login account unexpectedly is root")
        with sudo_shell(transport) as channel:
            yield channel
    finally:
        transport.close()


def su_phase(channel, phase, target):
    match = wait_match(channel, SU_PHASE, f"su switch {phase} prompt", timeout=25, completed=MENU_DONE)
    require(match.group(1).decode("ascii") == target, "su switch requested another target account")
    require(match.group(4).decode("ascii") == phase, "su switch requested another verification phase")
    change = match.group(3).decode("ascii")
    command = ("sudo -k " if target != "root" else "") + f"/usr/local/bin/vhm access-verify {change} {phase}"
    require(match.group(2).decode("ascii") == command, "su switch displayed an unexpected verification command")
    return change, command


def su_policy_snapshot():
    paths = [Path("/etc/pam.d") / name for name in ("su", "su-l", "common-auth", "sudo", "sudo-i", "vhm-access-sudo")]
    paths += [Path("/etc/sudoers"), *sorted(Path("/etc/sudoers.d").iterdir())]
    return {str(path): path.read_bytes() if path.is_file() else None for path in paths}


def su_verify_rejected(credentials, record, phase):
    from pwd import getpwnam

    username = credentials["key_user"]
    command = f"/usr/local/bin/vhm access-verify {record.name} {phase}"
    marker = record / f"access-verified-{phase}"
    spoofed = {
        **os.environ,
        "SUDO_USER": username,
        "SUDO_UID": str(getpwnam(username).pw_uid),
        "SUDO_COMMAND": command,
        "SSH_CONNECTION": "127.0.0.1 40222 127.0.0.1 2222",
    }
    result = subprocess.run(command.split(), env=spoofed, capture_output=True, check=False, timeout=20)
    require(result.returncode != 0 and not marker.exists(), "spoofed console context verified the su migration")
    root, _prompts = profile_login(credentials, "root", "key")
    require(root is not None, "root SSH closed before su login verification")
    try:
        channel = root.open_session(timeout=10)
        try:
            channel.exec_command(command)
            require(channel.recv_exit_status() != 0 and not marker.exists(), "root SSH verified an ordinary account's su migration")
        finally:
            channel.close()
    finally:
        root.close()


def su_factor_checks(credentials, channel, target):
    username = credentials["key_user"]
    for options in (
        {"key_mode": "missing"}, {"key_mode": "wrong"},
        {"password_mode": "missing"}, {"password_mode": "wrong"},
        {"token_mode": "missing"}, {"token_mode": "wrong"}, {"token_mode": "foreign"},
    ):
        reject_profile(credentials, username, "key_password_totp", **options)
    reject_profile(credentials, username, "password")
    denied = sudo_command(channel, credentials, username=username, noninteractive=True, invalidate=True)
    require(denied.status != 0, "SSH login account obtained sudo privileges")
    for password_mode in ("wrong", "login", "missing"):
        result = su_command(channel, credentials, target, password_mode=password_mode)
        require(result.status != 0 and result.passwords > 0 and not result.ran_as_root,
                "su accepted an incorrect target password: " + result.detail())
    result = su_command(channel, credentials, target)
    require(result.status == 0 and result.passwords == 1 and result.tokens == 0,
            "su did not use the target account's password: " + result.detail())
    require(result.ran_as_root == (target == "root"), "su entered an unexpected account")


def su_switch_checks(credentials):
    username = credentials["key_user"]
    changes = Path(credentials["work"]) / "state" / "changes"
    ssh_config = Path("/etc/ssh/sshd_config")
    original_ssh = ssh_config.read_bytes()
    original_pam = pam_snapshot()
    original_policy = su_policy_snapshot()
    groups = subprocess.check_output(["id", "-Gn", "--", username], text=True, timeout=10).split()
    require(groups == [username], "su fixture account already has supplementary privileges")
    root, _prompts = profile_login(credentials, "root", "key")
    require(root is not None, "root SSH login failed before su workflows")
    try:
        with sudo_shell(root) as control:
            for target, scenario, seconds in (
                ("root", "unverified", 90), ("root", "timeout", 30),
                ("root", "confirmed", 240), (credentials["other"], "confirmed", 120),
            ):
                with password_shell(credentials, username) as old:
                    control.sendall(f"/usr/local/bin/vhm test-su-switch {seconds} {target}; printf '\\nVHM_MENU_DONE:%s\\n' \"$?\"\n")
                    wait_marker(control, CONFIRM_PROMPT, "su migration confirmation", completed=MENU_DONE)
                    control.sendall("yes\n")
                    change, command = su_phase(control, "login", target)
                    record = changes / change
                    marker = record / "access-verified-login"
                    require((record / "access-kind").read_text().strip() == "su" and
                            (record / "access-target").read_text().strip() == target,
                            "su migration did not record its authentication target")
                    require(not marker.exists(), "su login verified before the replacement SSH session")
                    legacy_login(credentials, "root", True)
                    require(su_policy_snapshot() == original_policy, "su migration changed su, sudo or shared PAM policies")
                    if scenario == "unverified":
                        control.sendall("yes\n")
                    else:
                        stale = su_command(old, credentials, target, command)
                        require(stale.status != 0 and not marker.exists(), "old SSH connection verified the su migration")
                        if scenario == "confirmed" and target == "root":
                            su_verify_rejected(credentials, record, "login")
                        with su_login_shell(credentials) as fresh:
                            if scenario == "confirmed" and target == "root":
                                su_factor_checks(credentials, fresh, target)
                            result = su_command(fresh, credentials, target, command)
                            expected_prompts = 1 if target == "root" else 2
                            require(result.status == 0 and result.passwords == expected_prompts and
                                    result.tokens == 0 and marker.is_file(),
                                    "new SSH and su login verification failed: " + result.detail())
                            control.sendall("yes\n")
                            wait_marker(control, "输入 yes 确认关闭 root SSH，其他输入取消：", "su cutover confirmation", completed=MENU_DONE)
                            control.sendall("yes\n")
                            final_change, final_command = su_phase(control, "final", target)
                            require(final_change == change, "su migration changed transaction between phases")
                            legacy_login(credentials, "root", False)
                            legacy_login(credentials, "root", False, password=True)
                            legacy_login(credentials, credentials["other"], False)
                            legacy_login(credentials, credentials["user"], False)
                            require(su_policy_snapshot() == original_policy, "SSH cutover changed su or sudo policy")
                            if scenario == "confirmed":
                                final_marker = record / "access-verified-final"
                                stale = su_command(fresh, credentials, target, final_command)
                                require(stale.status != 0 and not final_marker.exists(), "reused login connection verified the final su phase")
                                with su_login_shell(credentials) as final:
                                    result = su_command(final, credentials, target, final_command)
                                    require(result.status == 0 and result.passwords == expected_prompts and
                                            result.tokens == 0 and final_marker.is_file(),
                                            "fresh SSH and su final verification failed: " + result.detail())
                                control.sendall("yes\n")
                    status = menu_done(control, f"su switch {target} {scenario} result", timeout=seconds + 15)
                if scenario == "confirmed":
                    require(status == 0 and (record / "status").read_text().strip() == "confirmed",
                            "su migration did not commit after both new-session verifications")
                    require(subprocess.check_output(["id", "-Gn", "--", username], text=True, timeout=10).split() == groups,
                            "su migration changed login-account group privileges")
                    with su_login_shell(credentials) as final:
                        denied = sudo_command(final, credentials, username=username, noninteractive=True, invalidate=True)
                        require(denied.status != 0, "confirmed SSH login account unexpectedly obtained sudo")
                    control.sendall(f"/usr/local/bin/vhm test-root-rollback {change}; printf '\\nVHM_MENU_DONE:%s\\n' \"$?\"\n")
                    require(menu_done(control, "su migration cleanup") == 0, "confirmed su migration could not be rolled back")
                require((record / "status").read_text().strip() == "rolled_back" and ssh_config.read_bytes() == original_ssh,
                        f"su migration {scenario} did not restore SSH")
                require(pam_snapshot() == original_pam and su_policy_snapshot() == original_policy,
                        f"su migration {scenario} did not restore PAM and sudo policy")
                legacy_login(credentials, "root", True)
                legacy_login(credentials, username, True)
                print(f"PASS access-auth su-switch-{target}-{scenario}")
    finally:
        root.close()


def boot_ticks():
    with Path("/proc/uptime").open() as stream:
        return int(float(stream.readline().split()[0]) * os.sysconf("SC_CLK_TCK"))


def verify_checks(credentials, change, phase):
    require(change and re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9]+", change), "invalid change fixture")
    record = Path(credentials["work"]) / "state" / "changes" / change
    marker = record / f"access-verified-{phase}"
    command = f"/usr/local/bin/vhm access-verify {change} {phase}"
    require(not marker.exists(), "verification marker already exists")

    if phase == "login":
        old = positive_login(credentials)
        try:
            with sudo_shell(old) as channel:
                # The server session is already running when we set the cutoff.
                cutoff = boot_ticks()
                write_private(record / "access-cutoff", str(cutoff) + "\n")
                result = sudo_command(channel, credentials, command=command)
                require(result.both_factors, "old session skipped sudo authentication: " + result.detail())
                require(result.status != 0 and result.hints["old_session"] and not marker.exists(),
                        "old SSH session was not rejected by the freshness check: " + result.detail())
        finally:
            old.close()
    else:
        cutoff = boot_ticks()
        write_private(record / "access-cutoff", str(cutoff) + "\n")
    time.sleep(0.05)

    fresh = positive_login(credentials)
    try:
        with sudo_shell(fresh) as channel:
            result = sudo_command(channel, credentials, command=command)
            require(result.both_factors, "verification skipped either sudo factor: " + result.detail())
            require(result.status == 0 and marker.is_file(), "fresh SSH session failed to verify the change: " + result.detail())
    finally:
        fresh.close()

    content = marker.read_text().strip()
    require(re.fullmatch(r"[0-9]+:[0-9]+", content), "verification marker lacks an SSH process and timestamp")
    require(int(content.split(":", 1)[1]) > cutoff, "verification marker refers to an old session")
    info = marker.stat()
    require(info.st_uid == 0 and info.st_mode & 0o777 == 0o600, "verification marker is not root-private")


def expect_profile(credentials, username, mode, **options):
    transport, prompts = profile_login(credentials, username, mode, **options)
    require(transport is not None, f"SSH profile was rejected for {username} using {mode}")
    try:
        require((execute_id(transport, username, mode) == "0") == (username == "root"), "profile authenticated an unexpected account")
        password_required = mode in ("password_totp", "key_password", "key_password_totp")
        require((prompts["password"] > 0) == password_required, "profile used another account's password route")
        require((prompts["token"] > 0) == mode.endswith("_totp"), "profile used another account's TOTP route")
    finally:
        transport.close()


def reject_profile(credentials, username, mode, **options):
    transport, _prompts = profile_login(credentials, username, mode, **options)
    if transport is not None:
        transport.close()
        case = ",".join(name + "=" + value for name, value in sorted(options.items()))
        raise IntegrationFailure(f"SSH accepted a forbidden login for {username} using {mode} ({case})")


def profiles_check(credentials, updated=False):
    user = credentials["user"]
    key_user = credentials["key_user"]
    expect_profile(credentials, "root", "key_totp")
    expect_profile(credentials, key_user, "key_password" if updated else "key")
    expect_profile(credentials, user, "password" if updated else "password_totp")
    legacy_login(credentials, credentials["other"], True)
    for options in (
        {"key_mode": "missing"}, {"key_mode": "wrong"},
        {"token_mode": "missing"}, {"token_mode": "wrong"}, {"token_mode": "foreign"},
    ):
        reject_profile(credentials, "root", "key_totp", **options)
    reject_profile(credentials, "root", "password")
    reject_profile(credentials, key_user, "key", key_mode="wrong")
    reject_profile(credentials, key_user, "key", key_mode="missing")
    reject_profile(credentials, key_user, "password")
    if updated:
        reject_profile(credentials, key_user, "key")
        for options in (
            {"key_mode": "missing"}, {"key_mode": "wrong"},
            {"password_mode": "missing"}, {"password_mode": "wrong"},
        ):
            reject_profile(credentials, key_user, "key_password", **options)
        reject_profile(credentials, user, "password", password_mode="wrong")
        reject_profile(credentials, user, "password", password_mode="missing")
    else:
        reject_profile(credentials, user, "password")
        for options in (
            {"password_mode": "missing"}, {"password_mode": "wrong"},
            {"token_mode": "missing"}, {"token_mode": "wrong"}, {"token_mode": "foreign"},
        ):
            reject_profile(credentials, user, "password_totp", **options)


def managed_sudo_mode_checks(credentials, mode, final=False):
    if final:
        legacy_login(credentials, "root", False)
        legacy_login(credentials, "root", False, password=True)
        legacy_login(credentials, credentials["other"], False)
        transport = positive_login(credentials)
        transport.close()
        return
    transport = positive_login(credentials)
    root_mode = mode == "root_totp"
    options = {"password_account": "root", "token_account": "sudo"} if root_mode else {}
    try:
        with sudo_shell(transport) as channel:
            for login in (False, False, True, True):
                result = sudo_command(channel, credentials, login=login, **options)
                require(result.status == 0 and result.ran_as_root, "managed sudo mode did not run as root: " + result.detail())
                require(result.passwords > 0 and (result.tokens > 0) == root_mode, "managed sudo mode skipped required factors or changed mode: " + result.detail())
            result = sudo_command(channel, credentials, noninteractive=True, **options)
            require(result.status != 0, "managed sudo mode reused cached authorization: " + result.detail())
            factors = [("wrong", "correct"), ("missing", "correct")]
            if root_mode:
                factors += [("login", "correct"), ("correct", "wrong"), ("correct", "missing"),
                            ("correct", "login"), ("correct", "foreign")]
            for password_mode, token_mode in factors:
                result = sudo_command(channel, credentials, password_mode, token_mode, **options)
                require(result.status != 0, "managed sudo mode accepted another or missing factor: " + result.detail())
            if root_mode:
                for target in ("root", credentials["other"]):
                    for login in (False, True):
                        result = su_command(channel, credentials, target, login=login)
                        require(result.status != 0 and result.passwords == 0, "ordinary caller bypassed su restriction: " + result.detail())
    finally:
        transport.close()
    original_sudo_check(credentials, credentials["other"])


def check(arguments):
    credentials = json.loads((Path(arguments.work) / "fixture.json").read_text())
    if arguments.stage in ("baseline", "rollback"):
        legacy_login(credentials, "root", True)
        legacy_login(credentials, "root", True, password=True)
        legacy_login(credentials, credentials["other"], True)
        original_sudo_check(credentials, credentials["user"])
    elif arguments.stage == "login-identity":
        with report_step(arguments.stage):
            ssh_login_checks(credentials)
    elif arguments.stage == "create-user":
        with report_step(arguments.stage):
            create_user_checks(credentials)
    elif arguments.stage == "stage-one":
        legacy_login(credentials, "root", True)
        legacy_login(credentials, "root", True, password=True)
        legacy_login(credentials, credentials["other"], True)
        transport = positive_login(credentials)
        transport.close()
        for key_mode, password_mode, token_mode in (
            ("missing", "correct", "correct"), ("wrong", "correct", "correct"),
            ("managed", "missing", "correct"), ("managed", "wrong", "correct"),
            ("managed", "correct", "missing"), ("managed", "correct", "wrong"),
        ):
            reject_profile(credentials, credentials["user"], "key_password_totp", key_mode=key_mode,
                           password_mode=password_mode, token_mode=token_mode)
    elif arguments.stage == "stage-two":
        legacy_login(credentials, "root", False)
        legacy_login(credentials, "root", False, password=True)
        legacy_login(credentials, credentials["other"], True)
        transport = positive_login(credentials)
        try:
            with report_step("managed sudo conversation"):
                sudo_checks(credentials, transport)
        finally:
            transport.close()
        with report_step("unmanaged sudo conversation"):
            original_sudo_check(credentials, credentials["other"])
    elif arguments.stage in ("profiles", "profiles-updated"):
        profiles_check(credentials, updated=arguments.stage == "profiles-updated")
    elif arguments.stage in ("root-totp", "root-totp-final", "user-password"):
        with report_step(arguments.stage):
            managed_sudo_mode_checks(credentials, "user_password" if arguments.stage == "user-password" else "root_totp",
                                     final=arguments.stage == "root-totp-final")
    elif arguments.stage in ("verify-login", "verify-final"):
        with report_step(arguments.stage):
            verify_checks(credentials, arguments.change, arguments.stage.removeprefix("verify-"))
    elif arguments.stage == "su-switch":
        with report_step(arguments.stage):
            su_switch_checks(credentials)
    elif arguments.stage == "admin-wizard":
        with report_step(arguments.stage):
            admin_wizard_checks(credentials)
    elif arguments.stage == "objects":
        with report_step(arguments.stage):
            object_checks(credentials)
    elif arguments.stage == "legacy-totp":
        with report_step(arguments.stage):
            legacy_totp_checks(credentials)
    print(f"PASS access-auth {arguments.stage}")


def main():
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "stage",
        choices=("fixture", "baseline", "login-identity", "create-user", "stage-one", "stage-two", "verify-login", "verify-final", "rollback", "profiles", "profiles-updated", "su-switch", "admin-wizard", "root-totp", "root-totp-final", "user-password", "objects", "legacy-totp"),
    )
    parser.add_argument("work")
    parser.add_argument("--key-file")
    parser.add_argument("--seed-file")
    parser.add_argument("--change")
    arguments = parser.parse_args()
    require(os.geteuid() == 0 and Path("/.dockerenv").exists() and os.environ.get("VHM_ACCESS_INTEGRATION") == "1",
            "run only in a disposable Docker container with VHM_ACCESS_INTEGRATION=1")
    if arguments.stage == "fixture":
        fixture(arguments)
    else:
        check(arguments)


if __name__ == "__main__":
    try:
        main()
    except IntegrationFailure as error:
        print(f"FAIL access-auth: {error}", file=sys.stderr)
        sys.exit(1)
    except BaseException as error:
        print(f"FAIL access-auth: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
