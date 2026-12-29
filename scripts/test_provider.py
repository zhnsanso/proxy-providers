#!/usr/bin/env python3
from __future__ import annotations

import argparse
import copy
import http.client
import json
import math
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from common import (
    atomic_write_json,
    atomic_write_text,
    dump_provider_yaml,
    dump_yaml,
)

PROVIDER_FILENAME = "vpngate.yaml"
META_FILENAME = "vpngate.meta.json"
DEFAULT_TEST_URL = "https://www.gstatic.com/generate_204"
DEFAULT_TIMEOUT_MS = 5000
DEFAULT_MAX_NODES = 8
PROBE_GROUP = "VPNGateProbe"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class ProbeError(RuntimeError):
    pass


@dataclass(frozen=True)
class Candidate:
    name: str
    proxy: dict[str, Any]
    info: dict[str, Any]


def _tail_text(text: str, limit: int = 4000) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[-limit:]


def load_candidates(
    yaml_path: Path | str, meta_path: Path | str
) -> tuple[list[Candidate], dict[str, Any]]:
    try:
        document = yaml.safe_load(Path(yaml_path).read_text(encoding="utf-8"))
        meta = json.loads(Path(meta_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError, json.JSONDecodeError) as exc:
        raise ProbeError(f"cannot read candidate files: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("proxies"), list):
        raise ProbeError("candidate YAML must contain a proxies list")
    if not isinstance(meta, dict) or meta.get("schema_version") != 1:
        raise ProbeError("candidate metadata has an unsupported schema")
    if not isinstance(meta.get("source"), dict):
        raise ProbeError("candidate metadata is missing the source description")
    proxies = document["proxies"]
    entries = meta.get("candidates")
    if not isinstance(entries, list) or len(entries) != len(proxies):
        raise ProbeError("candidate YAML and metadata have different candidate counts")
    if not proxies:
        raise ProbeError("candidate pool is empty")

    candidates: list[Candidate] = []
    seen: set[str] = set()
    for index, (proxy, info) in enumerate(zip(proxies, entries)):
        if not isinstance(proxy, dict) or not isinstance(info, dict):
            raise ProbeError(f"candidate {index + 1} is not a mapping")
        name = proxy.get("name")
        if not isinstance(name, str) or not name or info.get("name") != name:
            raise ProbeError(f"candidate {index + 1} has mismatched YAML and metadata names")
        if proxy.get("type") != "openvpn":
            raise ProbeError(f"candidate {name} is not an openvpn proxy")
        if name in seen:
            raise ProbeError(f"duplicate candidate name {name}")
        seen.add(name)
        candidates.append(Candidate(name=name, proxy=proxy, info=info))
    return candidates, meta


def build_probe_profile(
    proxies: list[dict[str, Any]],
    *,
    port: int,
    secret: str,
    group: str = PROBE_GROUP,
) -> dict[str, Any]:
    if not proxies:
        raise ValueError("probe profile needs at least one proxy")
    if not 1 <= port <= 65535:
        raise ValueError("controller port is out of range")
    if not secret:
        raise ValueError("controller secret is empty")
    names: list[str] = []
    seen: set[str] = set()
    copied: list[dict[str, Any]] = []
    for proxy in proxies:
        if not isinstance(proxy, dict):
            raise ValueError("proxy entry is not a mapping")
        name = proxy.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("proxy entry has no name")
        if proxy.get("type") != "openvpn":
            raise ValueError(f"proxy {name} is not an openvpn proxy")
        if name in seen:
            raise ValueError(f"duplicate proxy name {name}")
        seen.add(name)
        names.append(name)
        copied.append(copy.deepcopy(proxy))
    return {
        "mode": "rule",
        "log-level": "warning",
        "mixed-port": 0,
        "external-controller": f"127.0.0.1:{port}",
        "secret": secret,
        "proxies": copied,
        "proxy-groups": [
            {
                "name": group,
                "type": "select",
                "proxies": names,
            }
        ],
        "rules": ["MATCH,DIRECT"],
    }


def _delay_value(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value <= 0:
        return None
    return int(value)


def _successful(
    candidates: list[Candidate], delays: dict[str, Any]
) -> list[tuple[int, Candidate, int]]:
    if not isinstance(delays, dict):
        return []
    successful: list[tuple[int, Candidate, int]] = []
    for index, candidate in enumerate(candidates):
        delay = _delay_value(delays.get(candidate.name))
        if delay is not None:
            successful.append((index, candidate, delay))
    successful.sort(key=lambda item: (item[2], item[0]))
    return successful


def select_best(
    candidates: list[Candidate], delays: dict[str, Any], max_nodes: int
) -> list[dict[str, Any]]:
    if not 1 <= max_nodes <= 99:
        raise ValueError("max_nodes must be between 1 and 99")
    selected: list[dict[str, Any]] = []
    for rank, (_, candidate, delay) in enumerate(
        _successful(candidates, delays)[:max_nodes], start=1
    ):
        proxy = copy.deepcopy(candidate.proxy)
        proxy["name"] = f"VPNGate-{rank:02d}"
        selected.append({"proxy": proxy, "candidate": candidate, "delay_ms": delay})
    return selected


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_get(url: str, secret: str, timeout: float) -> tuple[int, bytes]:
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {secret}",
            "Accept": "application/json",
        },
    )
    try:
        with _LOCAL_OPENER.open(request, timeout=timeout) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ProbeError("controller response is too large")
            return int(response.status), body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(MAX_ERROR_BYTES)
        except OSError:
            body = b""
        finally:
            exc.close()
        return int(exc.code), body


def _body_tail(body: bytes, limit: int = 500) -> str:
    return _tail_text(body.decode("utf-8", errors="replace"), limit)


def wait_for_controller(
    port: int, secret: str, proc: subprocess.Popen[bytes], timeout: float = 20.0
) -> str:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/version"
    last_error = "no response"
    while True:
        if proc.poll() is not None:
            raise ProbeError(f"Concord exited during startup with code {proc.returncode}")
        try:
            status, body = _http_get(url, secret, timeout=1.0)
        except (OSError, http.client.HTTPException) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        else:
            if status == 200:
                try:
                    payload = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    last_error = "invalid /version JSON"
                else:
                    if isinstance(payload, dict) and payload.get("version"):
                        return str(payload["version"])
                    last_error = "unexpected /version payload"
            elif status == 401:
                raise ProbeError("Concord controller rejected the probe secret")
            else:
                last_error = f"controller /version returned HTTP {status}: {_body_tail(body)}"
        if time.monotonic() >= deadline:
            raise ProbeError(
                f"Concord controller was not ready within {timeout:g}s ({last_error})"
            )
        time.sleep(0.1)


def fetch_group_delays(
    port: int,
    secret: str,
    group: str,
    test_url: str,
    timeout_ms: int,
    candidate_names: list[str],
    overall_timeout: float,
) -> dict[str, int]:
    query = urllib.parse.urlencode({"url": test_url, "timeout": timeout_ms})
    path = f"/group/{urllib.parse.quote(group, safe='')}/delay?{query}"
    url = f"http://127.0.0.1:{port}{path}"
    try:
        status, body = _http_get(url, secret, overall_timeout)
    except (OSError, http.client.HTTPException) as exc:
        raise ProbeError(f"delay request failed: {exc}") from exc
    if status == 504:
        return {}
    if status != 200:
        raise ProbeError(f"delay request returned HTTP {status}: {_body_tail(body)}")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProbeError("delay response is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise ProbeError("delay response is not a JSON object")
    allowed = set(candidate_names)
    delays: dict[str, int] = {}
    for name, value in payload.items():
        if name not in allowed:
            continue
        delay = _delay_value(value)
        if delay is not None:
            delays[name] = delay
    return delays


def _stop_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def _log_tail(path: Path, limit: int = 4000) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return _tail_text(data.decode("utf-8", errors="replace"), limit)


def probe_nodes(
    concord_bin: Path | str,
    proxies: list[dict[str, Any]],
    *,
    test_url: str,
    timeout_ms: int,
    startup_timeout: float = 20.0,
    overall_timeout: float | None = None,
    probe_group: str = PROBE_GROUP,
) -> tuple[dict[str, int], str]:
    if not proxies:
        raise ProbeError("probe needs at least one candidate")
    binary = Path(concord_bin)
    if not binary.is_file():
        raise ProbeError(f"Concord binary not found: {binary}")
    binary = binary.resolve()
    if overall_timeout is None:
        overall_timeout = max(
            30.0, math.ceil(len(proxies) / 10) * (timeout_ms / 1000.0) + 30.0
        )

    with tempfile.TemporaryDirectory(prefix="vpngate-probe-") as tmp:
        work = Path(tmp)
        home = work / "home"
        home.mkdir()
        port = find_free_port()
        secret = secrets.token_hex(16)
        profile = build_probe_profile(proxies, port=port, secret=secret, group=probe_group)
        profile_path = work / "probe.yaml"
        atomic_write_text(profile_path, dump_yaml(profile))

        try:
            validation = subprocess.run(
                [str(binary), "-t", "-c", str(profile_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ProbeError(f"Cannot run Concord validation: {exc}") from exc
        if validation.returncode != 0:
            output = (
                validation.stdout.decode("utf-8", errors="replace")
                + "\n"
                + validation.stderr.decode("utf-8", errors="replace")
            )
            raise ProbeError(f"Concord rejected the probe profile: {_tail_text(output)}")

        log_path = work / "concord.log"
        proc: subprocess.Popen[bytes] | None = None
        failure: Exception | None = None
        delays: dict[str, int] = {}
        version = ""
        with log_path.open("wb") as log_file:
            try:
                proc = subprocess.Popen(
                    [
                        str(binary),
                        "run",
                        "-c",
                        str(profile_path),
                        "-d",
                        str(home),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    cwd=str(work),
                )
                version = wait_for_controller(port, secret, proc, startup_timeout)
                delays = fetch_group_delays(
                    port,
                    secret,
                    probe_group,
                    test_url,
                    timeout_ms,
                    [proxy["name"] for proxy in proxies],
                    overall_timeout,
                )
            except Exception as exc:
                failure = exc
            finally:
                if proc is not None:
                    _stop_process(proc)
        if failure is not None:
            tail = _log_tail(log_path)
            suffix = f"\n--- Concord log tail ---\n{tail}" if tail else ""
            raise ProbeError(f"{failure}{suffix}") from failure
        return delays, version


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Probe VPNGate OpenVPN candidates with Concord and publish the fastest nodes."
    )
    parser.add_argument(
        "--concord",
        default=os.environ.get("CONCORD_BIN", ""),
        help="path to the Concord executable (or CONCORD_BIN)",
    )
    parser.add_argument("--candidates", default="build/candidates.yaml")
    parser.add_argument("--candidates-meta", default="build/candidates.meta.json")
    parser.add_argument("--output-dir", default="dist")
    parser.add_argument(
        "--max-nodes",
        type=int,
        default=os.environ.get("MAX_NODES", str(DEFAULT_MAX_NODES)),
    )
    parser.add_argument(
        "--test-url",
        default=os.environ.get("TEST_URL", DEFAULT_TEST_URL),
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=os.environ.get("PROBE_TIMEOUT_MS", str(DEFAULT_TIMEOUT_MS)),
    )
    args = parser.parse_args(argv)
    if not args.concord:
        parser.error("--concord or CONCORD_BIN is required")
    if not 1 <= args.max_nodes <= 99:
        parser.error("--max-nodes must be between 1 and 99")
    if not 100 <= args.timeout_ms <= 120000:
        parser.error("--timeout-ms must be between 100 and 120000")
    parsed_url = urllib.parse.urlsplit(args.test_url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
        parser.error("--test-url must be an http(s) URL")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        candidates, candidates_meta = load_candidates(args.candidates, args.candidates_meta)
    except ProbeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    output_dir = Path(args.output_dir)
    for filename in (PROVIDER_FILENAME, META_FILENAME):
        (output_dir / filename).unlink(missing_ok=True)

    try:
        delays, concord_version = probe_nodes(
            args.concord,
            [candidate.proxy for candidate in candidates],
            test_url=args.test_url,
            timeout_ms=args.timeout_ms,
        )
    except ProbeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    selected = select_best(candidates, delays, args.max_nodes)
    passed_count = len(_successful(candidates, delays))
    if not selected:
        print(
            f"error: 0 of {len(candidates)} candidates passed the Concord delay test",
            file=sys.stderr,
        )
        return 1

    generated_at = datetime.now(timezone.utc).isoformat()
    proxies = [item["proxy"] for item in selected]
    selected_meta: list[dict[str, Any]] = []
    for item in selected:
        candidate: Candidate = item["candidate"]
        proxy = item["proxy"]
        selected_meta.append(
            {
                "name": proxy["name"],
                "candidate": candidate.name,
                "delay_ms": item["delay_ms"],
                "server": proxy["server"],
                "port": proxy["port"],
                "proto": proxy["proto"],
                "country": candidate.info.get("country"),
                "host_name": candidate.info.get("host_name"),
            }
        )
    meta = {
        "schema_version": 1,
        "generated_at": generated_at,
        "source": candidates_meta["source"],
        "probe": {
            "tool": "concord",
            "version": concord_version,
            "url": args.test_url,
            "timeout_ms": args.timeout_ms,
        },
        "counts": {
            "candidates": len(candidates),
            "passed": passed_count,
            "failed": len(candidates) - passed_count,
            "selected": len(selected),
        },
        "selected": selected_meta,
    }

    atomic_write_text(
        output_dir / PROVIDER_FILENAME,
        dump_provider_yaml(
            proxies,
            header=(
                "VPNGate OpenVPN proxy provider generated by proxy-providers.\n"
                "Sorted by Concord probe delay, fastest first."
            ),
        ),
    )
    atomic_write_json(output_dir / META_FILENAME, meta)

    print(
        f"concord={concord_version} candidates={len(candidates)} passed={passed_count} "
        f"selected={len(selected)}"
    )
    for entry in selected_meta:
        print(
            f"{entry['name']} delay={entry['delay_ms']}ms country={entry['country']} "
            f"server={entry['server']}:{entry['port']} proto={entry['proto']}"
        )
    print(f"output={output_dir / PROVIDER_FILENAME}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
