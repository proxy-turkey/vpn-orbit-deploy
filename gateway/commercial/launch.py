"""Commercial gateway launcher.

Verifies the pinned sing-box binary, writes a private temporary config, starts
the optional loopback UDP guard, sing-box and the token gateway, and
supervises all children. Only loopback ports are used for the inner services;
the public listener is the gateway. The node key is passed only to the
gateway child environment and never printed.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .config import BINARY_SHA256, build_server_config
from .gateway import resolve_port, validate_bind
from .keyring import load_public_keys
from .state import validate_node_url

REPO_ROOT = Path(__file__).resolve().parents[2]
GATEWAY_ROOT = REPO_ROOT / "gateway"
DEFAULT_TOKEN_KEYS = GATEWAY_ROOT / "authorized_keys.json"
STARTUP_TIMEOUT = 10.0
ENV_ALLOWLIST = ("PATH", "HOME", "TMPDIR", "LANG", "TZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_binary() -> Path:
    override = os.environ.get("ORBIT_SING_BOX")
    binary = Path(override) if override else REPO_ROOT / ".orbit" / "bin" / "sing-box"
    if not binary.exists():
        raise RuntimeError(f"sing-box binary not found: {binary}")
    info = binary.lstat()
    if not stat.S_ISREG(info.st_mode) or binary.is_symlink():
        raise RuntimeError(f"sing-box binary must be a regular file: {binary}")
    if not os.access(binary, os.X_OK):
        raise RuntimeError(f"sing-box binary is not executable: {binary}")
    if sha256_file(binary) != BINARY_SHA256:
        raise RuntimeError("sing-box binary SHA-256 does not match the pinned version")
    return binary


def resolve_token_keys(value: str | None) -> Path:
    """Resolve the keyring path; the gateway child runs with cwd=GATEWAY_ROOT."""
    if value:
        return Path(value).expanduser().resolve()
    env = os.environ.get("HYAENA_TOKEN_KEYS")
    if env:
        return Path(env).expanduser().resolve()
    return DEFAULT_TOKEN_KEYS


def resolve_state_file(value: str | None) -> Path | None:
    if not value:
        return None
    return Path(value).expanduser().resolve()


def pick_free_loopback_port(*exclude: int | None) -> int:
    for _ in range(64):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if port not in exclude:
            return port
    raise RuntimeError("no free loopback port found")


def _connect_host(listen: str) -> str:
    if listen in ("0.0.0.0", "::"):
        return "127.0.0.1" if listen == "0.0.0.0" else "::1"
    return listen


def wait_for_tcp(
    host: str,
    port: int,
    process: subprocess.Popen,
    timeout: float = STARTUP_TIMEOUT,
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.05)
    return False


def wait_for_healthz(
    host: str,
    port: int,
    process: subprocess.Popen,
    timeout: float = STARTUP_TIMEOUT,
) -> bool:
    deadline = time.monotonic() + timeout
    request = (
        f"GET /healthz HTTP/1.1\r\nHost: {host}:{port}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        response = b""
        try:
            with socket.create_connection((host, port), timeout=0.5) as sock:
                sock.settimeout(0.5)
                sock.sendall(request)
                while b"\r\n\r\n" not in response and len(response) < 4096:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    response += chunk
            status = response.split(b"\r\n", 1)[0].split()
            if (
                len(status) >= 2
                and status[0].startswith(b"HTTP/1.")
                and status[1] == b"200"
            ):
                return True
        except OSError:
            pass
        time.sleep(0.05)
    return False


def stop_child(process: subprocess.Popen | None, timeout: float = 5.0) -> None:
    if process is None or process.poll() is not None:
        return
    with contextlib.suppress(ProcessLookupError, OSError):
        process.terminate()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError, OSError):
            process.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=timeout)


def _exit_code(returncode: int) -> int:
    if returncode < 0:
        return 128 + (-returncode)
    return returncode if returncode else 1


def _child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {name: os.environ[name] for name in ENV_ALLOWLIST if name in os.environ}
    if extra:
        env.update(extra)
    return env


def fail(message: str) -> int:
    print(f"Error: {message}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hyaena Commercial gateway (token gateway + sing-box backend)"
    )
    parser.add_argument(
        "--bind",
        default=os.environ.get("HYAENA_BIND", "127.0.0.1"),
        help="public gateway listen address",
    )
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument(
        "--allow-root",
        action="store_true",
        help="allow running as root (Orbit container)",
    )
    parser.add_argument(
        "--enable-udp",
        action="store_true",
        help="route UDP through the loopback SOCKS5 UDP guard",
    )
    parser.add_argument("--token-keys", default=None)
    parser.add_argument("--state-file", default=None)
    args = parser.parse_args(argv)

    if os.geteuid() == 0 and not args.allow_root:
        return fail(
            "refusing to run as root; use an unprivileged user or pass --allow-root"
        )

    try:
        listen = validate_bind(args.bind)
        port = resolve_port(os.environ) if args.port is None else args.port
        if not 1 <= port <= 65535:
            raise ValueError("port must be between 1 and 65535")
    except ValueError as exc:
        return fail(str(exc))

    token_keys = resolve_token_keys(args.token_keys)
    state_file = resolve_state_file(args.state_file)
    try:
        load_public_keys(token_keys)
    except ValueError as exc:
        return fail(f"token keyring is invalid: {exc}")

    node_url = os.environ.get("HYAENA_NODE_URL", "")
    node_key = os.environ.get("HYAENA_NODE_KEY", "")
    if not node_url or not node_key:
        return fail("HYAENA_NODE_URL and HYAENA_NODE_KEY are required")
    try:
        node_url = validate_node_url(node_url)
    except ValueError as exc:
        return fail(str(exc))

    try:
        binary = find_binary()
    except RuntimeError as exc:
        return fail(str(exc))

    try:
        internal_port = pick_free_loopback_port(port)
        udp_guard_port = (
            pick_free_loopback_port(port, internal_port) if args.enable_udp else None
        )
    except RuntimeError as exc:
        return fail(str(exc))

    config = build_server_config(
        listen="127.0.0.1", port=internal_port, udp_guard_port=udp_guard_port
    )
    tempdir = Path(tempfile.mkdtemp(prefix="hyaena-commercial-"))
    os.chmod(tempdir, 0o700)
    config_path = tempdir / "config.json"

    children: list[subprocess.Popen] = []
    stop_requested = False
    udp_guard: subprocess.Popen | None = None

    def forward_signal(signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True
        for child in children:
            if child.poll() is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    child.send_signal(signum)

    try:
        descriptor = os.open(
            config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(config, handle, indent=2)
            handle.write("\n")

        check = subprocess.run(
            [str(binary), "check", "-c", str(config_path)],
            env=_child_env(),
            capture_output=True,
            text=True,
        )
        if check.returncode != 0:
            detail = (check.stderr or check.stdout).strip()
            return fail(f"sing-box config validation failed: {detail}")

        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, forward_signal)

        if udp_guard_port is not None:
            udp_guard = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "commercial.udp_guard",
                    "--port",
                    str(udp_guard_port),
                ],
                cwd=str(GATEWAY_ROOT),
                env=_child_env({"PYTHONPATH": str(GATEWAY_ROOT)}),
            )
            children.append(udp_guard)
            if stop_requested:
                return 0
            if not wait_for_tcp("127.0.0.1", udp_guard_port, udp_guard):
                if stop_requested:
                    return 0
                return fail("UDP guard did not start in time")

        sing_box = subprocess.Popen(
            [str(binary), "run", "--disable-color", "-c", str(config_path)],
            env=_child_env(),
        )
        children.append(sing_box)
        if stop_requested:
            return 0
        if not wait_for_tcp("127.0.0.1", internal_port, sing_box):
            if stop_requested:
                return 0
            return fail("sing-box backend did not answer in time")

        gateway_command = [
            sys.executable,
            "-m",
            "commercial.gateway",
            "--listen",
            listen,
            "--port",
            str(port),
            "--upstream-port",
            str(internal_port),
            "--token-keys",
            str(token_keys),
        ]
        if state_file is not None:
            gateway_command += ["--state-file", str(state_file)]
        gateway = subprocess.Popen(
            gateway_command,
            cwd=str(GATEWAY_ROOT),
            env=_child_env(
                {
                    "PYTHONPATH": str(GATEWAY_ROOT),
                    "HYAENA_NODE_URL": node_url,
                    "HYAENA_NODE_KEY": node_key,
                }
            ),
        )
        children.append(gateway)
        if stop_requested:
            return 0
        if not wait_for_healthz(_connect_host(listen), port, gateway):
            if stop_requested:
                return 0
            return fail("gateway did not become healthy")

        print(
            f"Hyaena Commercial: gateway {listen}:{port} "
            "(TLS terminator in front) started.",
            flush=True,
        )
        while True:
            if stop_requested:
                return 0
            sing_rc = sing_box.poll()
            if sing_rc is not None:
                return _exit_code(sing_rc)
            gateway_rc = gateway.poll()
            if gateway_rc is not None:
                return _exit_code(gateway_rc)
            if udp_guard is not None:
                udp_rc = udp_guard.poll()
                if udp_rc is not None:
                    return _exit_code(udp_rc)
            time.sleep(0.05)
    finally:
        for child in reversed(children):
            stop_child(child)
        shutil.rmtree(tempdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
