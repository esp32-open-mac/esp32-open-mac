#!/usr/bin/env python3
"""Host CLI for esp32-open-mac HTTP A/B OTA updates and remote bench commands.

Examples:
    python3 tools/ota_flash.py 192.168.10.100 --status
    python3 tools/ota_flash.py 192.168.10.100 build_s3/esp32-open-mac.bin
    python3 tools/ota_flash.py 192.168.10.100 build_s3/esp32-open-mac.bin --via root@openwrt
    python3 tools/ota_flash.py 192.168.10.100 --cmd "csi on 192.168.10.1 9100"
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import pathlib
import socket
import subprocess
import sys
import time


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class SshTunnel:
    def __init__(self, via: str | None, remote_host: str, remote_port: int) -> None:
        self.via = via
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.local_host = remote_host
        self.local_port = remote_port
        self._proc: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> tuple[str, int]:
        if not self.via:
            return self.local_host, self.local_port

        self.local_host = "127.0.0.1"
        self.local_port = pick_free_port()
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=10",
            "-N",
            "-L",
            f"127.0.0.1:{self.local_port}:{self.remote_host}:{self.remote_port}",
            self.via,
        ]
        self._proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                err = self._proc.stderr.read().decode("utf-8", "replace") if self._proc.stderr else ""
                raise RuntimeError(f"ssh tunnel failed: {err.strip()}")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.2)
                if s.connect_ex((self.local_host, self.local_port)) == 0:
                    return self.local_host, self.local_port
            time.sleep(0.1)
        self.__exit__(None, None, None)
        raise RuntimeError("timed out waiting for ssh tunnel")

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._proc = None


def http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, str]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        if body or method == "POST":
            hdrs.setdefault("Content-Length", str(len(body)))
        if len(body) > 4096:
            conn.putrequest(method, path)
            for k, v in hdrs.items():
                conn.putheader(k, v)
            conn.endheaders()
            mv = memoryview(body)
            for off in range(0, len(body), 4096):
                conn.send(mv[off : off + 4096])
                time.sleep(0.01)
        else:
            conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", "replace")
        return resp.status, data
    finally:
        conn.close()


def fetch_status(host: str, port: int, timeout: float = 8.0) -> dict:
    status, body = http_request(host, port, "GET", "/status", timeout=timeout)
    if status != 200:
        raise RuntimeError(f"GET /status returned {status}: {body.strip()}")
    return json.loads(body)


def main() -> int:
    parser = argparse.ArgumentParser(description="OTA updater and remote CLI for esp32-open-mac")
    parser.add_argument("host", help="Target node IPv4 address (e.g. 192.168.10.100)")
    parser.add_argument("firmware", nargs="?", help="Path to firmware .bin image to flash")
    parser.add_argument("--port", type=int, default=8080, help="Target OTA TCP port (default: 8080)")
    parser.add_argument("--token", default="", help="Optional X-OTA-Token header value")
    parser.add_argument("--via", default=None, help="Optional SSH jump host (e.g. root@openwrt)")
    parser.add_argument("--status", action="store_true", help="Query GET /status and exit")
    parser.add_argument("--cmd", default=None, help="Send a single CLI command via POST /cmd")
    parser.add_argument("--reboot", action="store_true", help="Reboot target via POST /reboot")
    parser.add_argument("--wait-confirm", type=int, default=35, help="Seconds to wait for reboot & confirm")
    args = parser.parse_args()

    auth_hdrs = {"X-OTA-Token": args.token} if args.token else {}

    with SshTunnel(args.via, args.host, args.port) as (h, p):
        if args.status:
            st = fetch_status(h, p)
            print(json.dumps(st, indent=2))
            return 0

        if args.cmd is not None:
            code, body = http_request(
                h, p, "POST", "/cmd", body=args.cmd.encode("utf-8"), headers=auth_hdrs
            )
            print(f"POST /cmd -> {code}: {body.strip()}")
            return 0 if code == 200 else 1

        if args.reboot:
            code, body = http_request(h, p, "POST", "/reboot", headers=auth_hdrs)
            print(f"POST /reboot -> {code}: {body.strip()}")
            return 0 if code == 200 else 1

        if not args.firmware:
            parser.error("provide firmware path, --status, --cmd, or --reboot")

        fw_path = pathlib.Path(args.firmware)
        data = fw_path.read_bytes()
        if not data or data[0] != 0xE9:
            print(f"error: {fw_path} is not a valid ESP firmware image (missing 0xE9 magic)", file=sys.stderr)
            return 1
        sha256_hex = hashlib.sha256(data).hexdigest()

        before = fetch_status(h, p)
        print(
            f"before: partition={before.get('partition')} mac={before.get('mac')} "
            f"free_dma={before.get('free_dma')} B pending_verify={before.get('pending_verify')}"
        )

        print(f"uploading {len(data)} bytes ({sha256_hex[:16]}...) to {args.host}:{args.port} ...")
        t0 = time.monotonic()
        hdrs = {
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(data)),
            "X-OTA-SHA256": sha256_hex,
            **auth_hdrs,
        }
        code, body = http_request(h, p, "POST", "/ota", body=data, headers=hdrs, timeout=90.0)
        elapsed = time.monotonic() - t0
        print(f"POST /ota -> {code} ({elapsed:.1f} s): {body.strip()}")
        if code != 200:
            return 1

        print("waiting for reboot and rollback confirmation ...")
        time.sleep(3.0)
        deadline = time.monotonic() + args.wait_confirm
        last_st: dict | None = None
        while time.monotonic() < deadline:
            try:
                st = fetch_status(h, p, timeout=2.5)
                last_st = st
                if st.get("partition") != before.get("partition") and not st.get("pending_verify"):
                    print(
                        f"after:  partition={st.get('partition')} uptime_s={st.get('uptime_s')} "
                        f"free_dma={st.get('free_dma')} B pending_verify={st.get('pending_verify')} (CONFIRMED)"
                    )
                    return 0
            except Exception:
                pass
            time.sleep(1.5)

        if last_st is not None:
            print(
                f"after:  partition={last_st.get('partition')} uptime_s={last_st.get('uptime_s')} "
                f"pending_verify={last_st.get('pending_verify')}",
                file=sys.stderr,
            )
        print("error: timed out waiting for new OTA partition confirmation", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
