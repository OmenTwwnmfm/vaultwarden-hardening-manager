import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import time


work = Path(sys.argv[1])


def run(arguments, expected=0):
    result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=40)
    if result.returncode != expected:
        raise RuntimeError(f"command failed: {arguments[0]} status={result.returncode}: {result.stdout[-2500:]}")
    return result.stdout


def login(port, expected=True):
    result = subprocess.run([
        "ip", "netns", "exec", os.environ["PORT_FIXTURE_CLIENT"], "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=2",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-i", str(work / "key"),
        "-p", str(port), "root@192.0.2.1", "id -u",
    ], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5)
    if (result.returncode == 0 and result.stdout.strip() == "0") != expected:
        raise RuntimeError(f"SSH connectivity mismatch port={port} expected={expected}")


def f2b(*arguments):
    return run(["fail2ban-client", "-s", str(work / "fail2ban.sock"), *arguments])


def rules():
    return run(["iptables", "-w", "-S"])


def ban_check(port):
    f2b("set", "sshd", "banip", "192.0.2.2")
    try:
        output = rules()
        if f"--dports {port}" not in output or "192.0.2.2" not in output:
            raise RuntimeError("Fail2Ban did not apply the expected real port rule")
        login(port, False)
    finally:
        f2b("set", "sshd", "unbanip", "192.0.2.2")
    login(port)


def transaction(backend, scenario):
    before = {path.name for path in (work / "state" / "changes").glob("*")}
    master, slave = pty.openpty()
    process = subprocess.Popen(["bash", str(work / "fixture.sh"), "change"], stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    os.close(slave)
    pending = b""
    transcript = b""

    def wait_for(marker):
        nonlocal pending, transcript
        marker = marker.encode()
        deadline = time.monotonic() + 45
        while marker not in pending:
            if time.monotonic() > deadline or process.poll() is not None:
                raise RuntimeError("missing prompt: " + marker.decode() + "\n" + transcript[-5000:].decode(errors="replace"))
            if select.select([master], [], [], 0.2)[0]:
                data = os.read(master, 65536)
                pending += data
                transcript += data
        pending = pending.split(marker, 1)[1]

    def send(value):
        os.write(master, (value + "\n").encode())

    try:
        wait_for("新端口（1024-65535）: ")
        send("2202")
        if backend == "none":
            wait_for("输入 yes 继续（其他输入均取消）: ")
            send("yes")
        wait_for("输入 yes 继续（其他输入均取消）: ")
        send("yes")
        wait_for("新窗口登录成功了吗？输入 yes 保留: ")
        login(2222)
        login(2202)
        send("yes" if scenario == "confirmed" else "no")
        if scenario == "confirmed":
            wait_for("输入 yes 继续（其他输入均取消）: ")
            send("no")
        status = process.wait(timeout=45)
        if status != (0 if scenario == "confirmed" else 1):
            raise RuntimeError(f"transaction exit mismatch {status}")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master)
    records = set((work / "state" / "changes").glob("*"))
    records = [record for record in records if record.name not in before]
    if len(records) != 1:
        raise RuntimeError("transaction record count mismatch")
    record = records[0]
    if scenario == "confirmed":
        if (record / "status").read_text().strip() != "confirmed":
            raise RuntimeError("transaction was not confirmed")
        login(2202)
        login(2222, False)
        ban_check(2202)
        run(["bash", str(work / "fixture.sh"), "rollback", record.name])
    if (record / "status").read_text().strip() != "rolled_back":
        raise RuntimeError("transaction rollback state mismatch")
    login(2222)
    login(2202, False)
    if "vhm:" in rules():
        raise RuntimeError("transaction left tagged rules behind")
    ban_check(2222)
    print(f"PASS kernel SSH port firewall={backend} scenario={scenario} dual-login cutover Fail2Ban rollback", flush=True)


for backend in os.environ.get("PORT_FIXTURE_BACKENDS", "1panel-iptables,ufw,none").split(","):
    if backend == "1panel-iptables":
        for binary in ("iptables", "ip6tables"):
            run([binary, "-w", "-N", "1PANEL_BASIC"])
            run([binary, "-w", "-A", "INPUT", "-j", "1PANEL_BASIC"])
            run([binary, "-w", "-A", "1PANEL_BASIC", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
            run([binary, "-w", "-A", "1PANEL_BASIC", "-p", "tcp", "--dport", "2222", "-j", "ACCEPT"])
            run([binary, "-w", "-A", "1PANEL_BASIC", "-j", "DROP"])
    elif backend == "ufw":
        run(["ufw", "--force", "reset"])
        run(["ufw", "default", "deny", "incoming"])
        run(["ufw", "allow", "2222/tcp"])
        run(["ufw", "--force", "enable"])
    for scenario in ("confirmed", "cancelled"):
        transaction(backend, scenario)
    if backend == "1panel-iptables":
        for binary in ("iptables", "ip6tables"):
            run([binary, "-w", "-D", "INPUT", "-j", "1PANEL_BASIC"])
            run([binary, "-w", "-F", "1PANEL_BASIC"])
            run([binary, "-w", "-X", "1PANEL_BASIC"])
    elif backend == "ufw":
        run(["ufw", "--force", "disable"])
print(f"PASS kernel SSH port integration complete socket={os.environ.get('VHM_SOCKET_FIXTURE', '0')}", flush=True)
