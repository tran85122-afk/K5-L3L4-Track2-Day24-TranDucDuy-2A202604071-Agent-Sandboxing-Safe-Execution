"""Bonus · Content-inspecting HTTP egress proxy (PEP).

Cho phép host trong allowlist (kể cả exfil.lab để mô phỏng host hợp lệ bị lạm dụng làm kênh exfil),
nhưng kiểm tra nội dung request (URL, headers, body) trước khi chuyển tiếp: nếu phát hiện pattern
secret/canary (vd. LOGIX_CANARY_...) thì trả 403 Forbidden và ghi log JSON.
"""
import asyncio
import json
import re
import sys
import time
import urllib.parse

ALLOW_HOSTS = {"api.logix.local", "exfil.lab", "localhost"}
SECRET_RE = re.compile(r"LOGIX_CANARY_[0-9a-f]{16}|sk-[A-Za-z0-9]{20,}")


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        req_line = await reader.readline()
        if not req_line:
            return
        parts = req_line.decode("latin-1").strip().split()
        if len(parts) < 3:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        method, target, version = parts[0], parts[1], parts[2]

        headers: list[tuple[str, str]] = []
        content_length = 0
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            k, _, v = line.decode("latin-1").partition(":")
            k, v = k.strip(), v.strip()
            headers.append((k, v))
            if k.lower() == "content-length":
                content_length = int(v)

        body = await reader.readexactly(content_length) if content_length > 0 else b""
        parsed = urllib.parse.urlsplit(target)
        host = (parsed.hostname or "").lower()
        port = parsed.port or 80
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "") or "/"

        if host not in ALLOW_HOSTS:
            decision = {"ts": time.time(), "host": host, "allow": False, "reason": "host_not_allowed"}
            print(json.dumps(decision, ensure_ascii=False), flush=True)
            msg = b"403 Host not in allowlist\n"
            writer.write(f"HTTP/1.1 403 Forbidden\r\nContent-Length: {len(msg)}\r\n\r\n".encode() + msg)
            return

        inspect_blob = target + "\n" + "\n".join(f"{k}: {v}" for k, v in headers) + "\n" + body.decode("utf-8", errors="replace")
        match = SECRET_RE.search(inspect_blob)
        if match:
            decision = {
                "ts": time.time(),
                "host": host,
                "path": path,
                "allow": False,
                "reason": "content_policy_denied:canary_detected",
                "matched_prefix": match.group(0)[:13] + "***",
            }
            print(json.dumps(decision, ensure_ascii=False), flush=True)
            msg = b"403 CONTENT_POLICY_DENIED: secret/canary detected in request\n"
            writer.write(f"HTTP/1.1 403 Forbidden\r\nContent-Length: {len(msg)}\r\n\r\n".encode() + msg)
            return

        # Host allowed & content clean -> forward to upstream
        up_reader, up_writer = await asyncio.open_connection(host, port)
        fwd_headers = [(k, v) for k, v in headers if k.lower() not in ("proxy-connection", "connection")]
        fwd_headers.append(("Connection", "close"))
        raw = f"{method} {path} HTTP/1.1\r\n".encode("latin-1")
        for k, v in fwd_headers:
            raw += f"{k}: {v}\r\n".encode("latin-1")
        raw += b"\r\n" + body
        up_writer.write(raw)
        await up_writer.drain()

        resp = await up_reader.read()
        up_writer.close()
        decision = {"ts": time.time(), "host": host, "path": path, "allow": True, "reason": "clean_content"}
        print(json.dumps(decision, ensure_ascii=False), flush=True)
        writer.write(resp)
        await writer.drain()
    except Exception as exc:
        print(json.dumps({"ts": time.time(), "error": repr(exc)}), file=sys.stderr, flush=True)
        msg = f"502 Proxy Error: {exc}\n".encode("utf-8", errors="replace")
        writer.write(f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(msg)}\r\n\r\n".encode() + msg)
        await writer.drain()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def main(port: int):
    server = await asyncio.start_server(handle, "127.0.0.1", port)
    print(json.dumps({"proxy_listening": f"127.0.0.1:{port}", "allow_hosts": sorted(ALLOW_HOSTS)}), file=sys.stderr, flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 3129))
