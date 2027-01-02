"""沙箱进程管理。

快照进程启动时载入代码，环境变量全部清空（不含任何凭据）；每次测试从它 fork 一个干净的子进程，禁网、限资源，跑完即销毁。
这是进程级隔离。部署要求里的"独立虚拟机或容器"在此之外由部署方式提供（运维说明 3.6）。
"""
import json
import os
import select
import struct
import subprocess
import sys
import tempfile
import threading
import time

from ..common import now_iso

TIMEOUT = 90
_done: list[bool] = []


class SandboxError(Exception):
    pass


def _write(fd: int, data: bytes):
    data = struct.pack(">I", len(data)) + data
    while data:
        data = data[os.write(fd, data):]


def _read(fd: int, deadline: float) -> bytes:
    def exactly(n):
        buf = b""
        while len(buf) < n:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise SandboxError("沙箱超时，已强制销毁")
            part = os.read(fd, n - len(buf))
            if not part:
                raise SandboxError("沙箱进程意外退出")
            buf += part
        return buf
    return exactly(struct.unpack(">I", exactly(4))[0])


class Pool:
    def __init__(self):
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None

    def _start(self) -> subprocess.Popen:
        if self.proc and self.proc.poll() is None:
            return self.proc
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1"}
        # -I：不读当前目录、不读 PYTHON* 环境变量
        self.proc = subprocess.Popen([sys.executable, "-I", "-m", "aigs.bench.sandbox"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd="/", bufsize=0)
        return self.proc

    def run(self, job: dict) -> dict:
        """一次只跑一个，避免测试占满控制面所在机器。"""
        with self.lock:
            proc = self._start()
            started = now_iso()
            try:
                _write(proc.stdin.fileno(), json.dumps(job, ensure_ascii=False).encode())
                out = json.loads(_read(proc.stdout.fileno(), time.monotonic() + TIMEOUT))
            except (SandboxError, OSError) as e:
                self.stop()
                raise SandboxError(str(e) or "沙箱通信失败") from e
        if "error" in out:
            raise SandboxError(out["error"])
        return {**out, "started_at": started, "destroyed_at": now_iso(), "tier": "A"}

    def stop(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait(5)
            self.proc = None


def _isolate(work: str) -> str:
    """禁网：能用网络命名空间就用；再加一道审计钩子，任何连接、监听、域名解析都直接报错。"""
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (TIMEOUT, TIMEOUT))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 2**20, 16 * 2**20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # 在已经占用的地址空间之上再给 1 GB
    with open("/proc/self/statm") as f:
        used = int(f.read().split()[0]) * resource.getpagesize()
    resource.setrlimit(resource.RLIMIT_AS, (used + 2**30, used + 2**30))
    try:
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
        level = "独立进程，独立网络命名空间（无网络）"
    except (OSError, AttributeError):
        level = "独立进程，禁止联网"

    allowed = tuple(os.path.realpath(p) + os.sep for p in {work, sys.prefix, sys.base_prefix, os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "/usr/share", "/etc/ssl"}) + ("/dev/null", "/dev/urandom", "/proc/self/")

    def deny(event, args):
        if _done:
            return  # 测试已经跑完，只剩清理工作目录
        if event in ("socket.connect", "socket.bind", "socket.sendto", "socket.sendmsg", "socket.getaddrinfo", "socket.gethostbyname", "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn"):
            raise PermissionError(f"沙箱禁止 {event}")
        if event in ("open", "sqlite3.connect") and isinstance(args[0], str | bytes):
            # 只能碰自己的工作目录和程序自带的文件：控制面的数据目录里有数据库，也有按环境变量配置的密钥
            path = os.path.realpath(os.fsdecode(args[0]))
            if not path.startswith(allowed):
                raise PermissionError(f"沙箱禁止访问 {path}")
    sys.addaudithook(deny)
    return level


def _child(job: dict, fd: int):
    with tempfile.TemporaryDirectory(prefix="aigs-sandbox-") as work:
        os.chdir(work)
        try:
            level = _isolate(work)
            if job.get("probe"):
                out = {"env": dict(os.environ), "isolation": level, "net": _probe(), "files": _probe_files()}
            else:
                from .runner import run_agent_job, run_job
                out = {**(run_agent_job if "agent" in job else run_job)(job, work), "isolation": level}
        except Exception as e:
            out = {"error": f"沙箱执行出错：{type(e).__name__} {e}"[:300]}
        _done.append(True)
        os.chdir("/")
    _write(fd, json.dumps(out, ensure_ascii=False).encode())


def _probe() -> str:
    """测试用：确认真的连不出去。"""
    import socket
    try:
        socket.create_connection(("127.0.0.1", 9), timeout=1)
    except PermissionError:
        return "denied"
    except OSError as e:
        return type(e).__name__
    return "connected"


def _probe_files() -> dict:
    out = {}
    for p in ("/etc/passwd", "/proc/1/environ", "ok.txt"):
        try:
            with open(p, "w" if p == "ok.txt" else "r"):
                out[p] = "opened"
        except OSError as e:
            out[p] = type(e).__name__
    return out


def main():
    from . import runner  # noqa: F401  预先载入，作为快照
    inp, out = sys.stdin.fileno(), sys.stdout.fileno()
    while True:
        try:
            job = json.loads(_read(inp, time.monotonic() + 10**9))
        except SandboxError:
            return
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                _child(job, w)
            finally:
                os._exit(0)
        os.close(w)
        try:
            data = _read(r, time.monotonic() + TIMEOUT)
        except SandboxError as e:
            data = json.dumps({"error": str(e)}, ensure_ascii=False).encode()
        os.close(r)
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        _write(out, data)


if __name__ == "__main__":
    main()
