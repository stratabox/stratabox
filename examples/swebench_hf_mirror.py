#!/usr/bin/env python3
"""Local Hugging Face Hub + CDN HTTP Range mirror for offline SWE-bench benchmarks.

Simulates the two-hop Hugging Face Hub resolve architecture over a local export
directory produced by ``stratabox layer publish-dir`` and ``swebench_pack_3layer.py``:

1. Hub listener (``/datasets/<org>/<repo>/resolve/<rev>/<path>``) responds with
   ``302 Found`` redirecting to a separate local CDN listener port.
2. CDN listener rejects leaked SigV4 or stale ``Host`` headers across the redirect,
   returns ``403 Forbidden`` on ``HEAD`` (matching presigned GET-only LFS URLs),
   serves ``206 Partial Content`` byte ranges via ``os.pread``, and tracks exact
   wire bytes served at ``GET /__stats``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import socketserver
import threading
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

_STREAM_BLOCK_BYTES = 65_536
_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$", re.IGNORECASE)
_RESOLVE_RE = re.compile(
    r"^/(?:(?:datasets|models|spaces)/)?[^/]+/[^/]+/resolve/[^/]+/(.+)$"
)
_FORBIDDEN_ANON_HEADERS = (
    "authorization",
    "x-amz-date",
    "x-amz-content-sha256",
    "x-amz-security-token",
)


class _ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 512


@dataclass
class MirrorStats:
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    redirect_count: int = 0
    head_403_count: int = 0
    range_requests: int = 0
    range_bytes_served: int = 0
    full_get_requests: int = 0
    total_bytes_served: int = 0

    def reset(self) -> None:
        with self.lock:
            self.redirect_count = 0
            self.head_403_count = 0
            self.range_requests = 0
            self.range_bytes_served = 0
            self.full_get_requests = 0
            self.total_bytes_served = 0

    def snapshot(self, hub_endpoint: str, cdn_endpoint: str, root_dir: Path) -> dict[str, Any]:
        with self.lock:
            return {
                "hf_endpoint": hub_endpoint,
                "cdn_endpoint": cdn_endpoint,
                "root_dir": str(root_dir),
                "redirect_count": self.redirect_count,
                "head_403_count": self.head_403_count,
                "range_requests": self.range_requests,
                "range_bytes_served": self.range_bytes_served,
                "full_get_requests": self.full_get_requests,
                "total_bytes_served": self.total_bytes_served,
            }


def _resolve_safe_path(root_dir: Path, rel_raw: str) -> Path | None:
    rel_clean = unquote(rel_raw).lstrip("/")
    if not rel_clean:
        return None
    candidate = (root_dir / rel_clean).resolve()
    try:
        candidate.relative_to(root_dir)
    except ValueError:
        return None
    return candidate if candidate.is_file() else None


def _parse_range_header(header_val: str, size: int) -> tuple[int, int] | None:
    match = _RANGE_RE.match(header_val.strip())
    if not match or size <= 0:
        return None
    start_s, end_s = match.group(1), match.group(2)
    if not start_s and not end_s:
        return None
    if not start_s:
        suffix = int(end_s)
        if suffix <= 0:
            return None
        return max(0, size - suffix), size - 1
    start = int(start_s)
    if start >= size:
        return None
    end = min(size - 1, int(end_s)) if end_s else size - 1
    if end < start:
        return None
    return start, end


class LocalHfMirror:
    """Two-port local Hugging Face Hub + CDN Range mirror."""

    def __init__(
        self,
        root_dir: str | Path,
        *,
        host: str = "127.0.0.1",
        hub_port: int = 18990,
        cdn_port: int = 0,
        verbose: bool = False,
    ) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.host = host
        self.verbose = verbose
        self.stats = MirrorStats()
        self._cdn_server = _ReusableThreadingHTTPServer(
            (host, cdn_port), self._make_cdn_handler()
        )
        self.cdn_port = int(self._cdn_server.server_address[1])
        self._hub_server = _ReusableThreadingHTTPServer(
            (host, hub_port), self._make_hub_handler()
        )
        self.hub_port = int(self._hub_server.server_address[1])
        self._threads: list[threading.Thread] = []

    @property
    def hf_endpoint(self) -> str:
        return f"http://{self.host}:{self.hub_port}"

    @property
    def cdn_endpoint(self) -> str:
        return f"http://{self.host}:{self.cdn_port}"

    def _make_hub_handler(self) -> type[BaseHTTPRequestHandler]:
        mirror = self

        class HubHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                if mirror.verbose:
                    super().log_message(fmt, *args)

            def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_POST(self) -> None:
                path = urlsplit(self.path).path
                content_len = int(self.headers.get("Content-Length", "0") or "0")
                if content_len > 0:
                    self.rfile.read(content_len)
                if path == "/__reset":
                    mirror.stats.reset()
                    self._send_json(
                        HTTPStatus.OK,
                        mirror.stats.snapshot(
                            mirror.hf_endpoint, mirror.cdn_endpoint, mirror.root_dir
                        ),
                    )
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

            def _handle_read(self) -> None:
                path = urlsplit(self.path).path
                if path == "/healthz":
                    self._send_json(HTTPStatus.OK, {"status": "ok"})
                    return
                if path == "/__stats":
                    self._send_json(
                        HTTPStatus.OK,
                        mirror.stats.snapshot(
                            mirror.hf_endpoint, mirror.cdn_endpoint, mirror.root_dir
                        ),
                    )
                    return

                match = _RESOLVE_RE.match(path)
                if not match:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "invalid resolve route"})
                    return

                rel_path = match.group(1)
                if _resolve_safe_path(mirror.root_dir, rel_path) is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "object not found"})
                    return

                with mirror.stats.lock:
                    mirror.stats.redirect_count += 1

                req_host = (self.headers.get("Host") or "").partition(":")[0].strip()
                redirect_host = (
                    req_host
                    if req_host and mirror.host in ("0.0.0.0", "::")
                    else mirror.host
                )
                location = f"http://{redirect_host}:{mirror.cdn_port}/cas/{rel_path.lstrip('/')}"
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = _handle_read
            do_HEAD = _handle_read

        return HubHandler

    def _make_cdn_handler(self) -> type[BaseHTTPRequestHandler]:
        mirror = self
        expected_hosts = {
            f"{mirror.host}:{int(mirror._cdn_server.server_address[1])}"
            if hasattr(mirror, "_cdn_server")
            else "",
        }

        class CdnHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                if mirror.verbose:
                    super().log_message(fmt, *args)

            def _validate_redirected_headers(self) -> bool:
                for hdr in _FORBIDDEN_ANON_HEADERS:
                    if self.headers.get(hdr) is not None:
                        msg = f"unexpected auth header on anonymous cdn: {hdr}".encode()
                        self.send_response(HTTPStatus.BAD_REQUEST)
                        self.send_header("Content-Length", str(len(msg)))
                        self.end_headers()
                        if self.command != "HEAD":
                            self.wfile.write(msg)
                        return False

                host_hdr = (self.headers.get("Host") or "").strip().lower()
                if mirror.host in ("0.0.0.0", "::"):
                    valid_port_suffix = f":{mirror.cdn_port}"
                    host_ok = not host_hdr or host_hdr.endswith(valid_port_suffix)
                else:
                    valid_hosts = {
                        f"{mirror.host}:{mirror.cdn_port}",
                        f"localhost:{mirror.cdn_port}",
                    }
                    host_ok = not host_hdr or host_hdr in valid_hosts or host_hdr in expected_hosts
                if not host_ok:
                    msg = f"mismatched Host header on cdn: {host_hdr}".encode()
                    self.send_response(HTTPStatus.MISDIRECTED_REQUEST)
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(msg)
                    return False
                return True

            def do_HEAD(self) -> None:
                if not self._validate_redirected_headers():
                    return
                with mirror.stats.lock:
                    mirror.stats.head_403_count += 1
                self.send_response(HTTPStatus.FORBIDDEN)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self) -> None:
                if not self._validate_redirected_headers():
                    return
                path = urlsplit(self.path).path
                if not path.startswith("/cas/"):
                    self.send_response(HTTPStatus.NOT_FOUND)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                target = _resolve_safe_path(mirror.root_dir, path[len("/cas/") :])
                if target is None:
                    self.send_response(HTTPStatus.NOT_FOUND)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                fd = os.open(target, os.O_RDONLY)
                try:
                    total_size = os.fstat(fd).st_size
                    range_hdr = self.headers.get("Range")
                    if range_hdr is not None:
                        bounds = _parse_range_header(range_hdr, total_size)
                        if bounds is None:
                            self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                            self.send_header("Content-Range", f"bytes */{total_size}")
                            self.send_header("Content-Length", "0")
                            self.end_headers()
                            return
                        start, end = bounds
                        length = end - start + 1
                        self.send_response(HTTPStatus.PARTIAL_CONTENT)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Range", f"bytes {start}-{end}/{total_size}")
                        self.send_header("Content-Length", str(length))
                        self.end_headers()
                        self._stream_pread(fd, start, length)
                        with mirror.stats.lock:
                            mirror.stats.range_requests += 1
                            mirror.stats.range_bytes_served += length
                            mirror.stats.total_bytes_served += length
                        return

                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(total_size))
                    self.end_headers()
                    self._stream_pread(fd, 0, total_size)
                    with mirror.stats.lock:
                        mirror.stats.full_get_requests += 1
                        mirror.stats.total_bytes_served += total_size
                finally:
                    os.close(fd)

            def _stream_pread(self, fd: int, offset: int, length: int) -> None:
                remaining = length
                cursor = offset
                while remaining > 0:
                    chunk = os.pread(fd, min(_STREAM_BLOCK_BYTES, remaining), cursor)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    cursor += len(chunk)
                    remaining -= len(chunk)

        return CdnHandler

    def start(self) -> LocalHfMirror:
        for name, srv in (("hf-cdn", self._cdn_server), ("hf-hub", self._hub_server)):
            thread = threading.Thread(target=srv.serve_forever, name=name, daemon=True)
            thread.start()
            self._threads.append(thread)
        return self

    def close(self) -> None:
        self._hub_server.shutdown()
        self._cdn_server.shutdown()
        self._hub_server.server_close()
        self._cdn_server.server_close()
        for thread in self._threads:
            thread.join(timeout=2.0)
        self._threads.clear()

    def __enter__(self) -> LocalHfMirror:
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Serve a local layer publish-dir tree as a Hugging Face Range endpoint."
    )
    parser.add_argument(
        "--root-dir",
        default="/var/tmp/stratabox-swebench-hf",
        help="Export directory containing index.json, layers/, and blobs/",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18990, help="Hub listener port")
    parser.add_argument("--cdn-port", type=int, default=0, help="CDN redirect listener port")
    parser.add_argument("--ready-file", default="", help="Optional atomic ready JSON output path")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    stop_event = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop_event.set())

    with LocalHfMirror(
        args.root_dir,
        host=args.host,
        hub_port=args.port,
        cdn_port=args.cdn_port,
        verbose=args.verbose,
    ) as mirror:
        info = mirror.stats.snapshot(mirror.hf_endpoint, mirror.cdn_endpoint, mirror.root_dir)
        if args.ready_file:
            ready_path = Path(args.ready_file)
            ready_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = ready_path.with_suffix(".tmp")
            tmp_path.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp_path, ready_path)
        print(json.dumps(info), flush=True)
        stop_event.wait()


if __name__ == "__main__":
    main()
