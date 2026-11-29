"""Stdio & Streamable HTTP transports and CLI for MCP Security Proxy (Phase 10 / v2.0-M3)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request, Response, status
from fastapi.responses import JSONResponse

from guard_core.rule_loader import RuleLoader
from mcp_proxy.inspector import MCPSecurityProxyEngine
from mcp_proxy.pin_store import ToolPinStore

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "config" / "rules.yaml"
DEFAULT_PINS_PATH = Path("data/mcp_tool_pins.json")


async def proxy_jsonrpc_streams(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    server_reader: asyncio.StreamReader,
    server_writer: asyncio.StreamWriter,
    engine: MCPSecurityProxyEngine,
) -> None:
    """Bidirectionally proxy newline-delimited JSON-RPC 2.0 streams with security inspection."""

    async def _c2s() -> None:
        while True:
            raw = await client_reader.readline()
            if not raw:
                break
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                server_writer.write(raw)
                await server_writer.drain()
                continue

            if not isinstance(msg, dict):
                server_writer.write(raw)
                await server_writer.drain()
                continue

            fwd_msg, err_resp = engine.inspect_client_message(msg)
            if err_resp is not None:
                out = (json.dumps(err_resp, ensure_ascii=False) + "\n").encode("utf-8")
                client_writer.write(out)
                await client_writer.drain()
                continue

            if fwd_msg is not None:
                out = (json.dumps(fwd_msg, ensure_ascii=False) + "\n").encode("utf-8")
                server_writer.write(out)
                await server_writer.drain()

        try:
            server_writer.write_eof()
        except (AttributeError, NotImplementedError, RuntimeError, OSError):
            pass

    async def _s2c() -> None:
        while True:
            raw = await server_reader.readline()
            if not raw:
                break
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                client_writer.write(raw)
                await client_writer.drain()
                continue

            if isinstance(msg, dict):
                safe_msg = engine.inspect_server_message(msg)
                out = (json.dumps(safe_msg, ensure_ascii=False) + "\n").encode("utf-8")
            else:
                out = raw

            client_writer.write(out)
            await client_writer.drain()

    await asyncio.gather(_c2s(), _s2c())


async def run_stdio_proxy(
    command: list[str],
    *,
    engine: MCPSecurityProxyEngine,
) -> int:
    """Launch a child MCP stdio server and proxy stdin/stdout through ``engine``."""
    proc = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=sys.stderr,
    )
    assert proc.stdin is not None and proc.stdout is not None

    loop = asyncio.get_running_loop()
    client_reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(client_reader)
    await loop.connect_read_pipe(lambda: protocol, sys.stdin)

    transport, write_proto = await loop.connect_write_pipe(
        asyncio.streams.FlowControlMixin, sys.stdout
    )
    client_writer = asyncio.StreamWriter(transport, write_proto, client_reader, loop)

    try:
        await proxy_jsonrpc_streams(
            client_reader=client_reader,
            client_writer=client_writer,
            server_reader=proc.stdout,
            server_writer=proc.stdin,
            engine=engine,
        )
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except TimeoutError:
                proc.kill()
        client_writer.close()

    return int(proc.returncode or 0)


def create_mcp_http_app(
    *,
    upstream_url: str,
    engine: MCPSecurityProxyEngine,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create a FastAPI transparent security proxy for Streamable HTTP MCP servers."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        owns_client = http_client is None
        client = http_client or httpx.AsyncClient(timeout=httpx.Timeout(30.0))
        app.state.http_client = client
        app.state.engine = engine
        app.state.upstream_url = upstream_url
        try:
            yield
        finally:
            if owns_client:
                await client.aclose()

    app = FastAPI(title="LLM Security Gateway MCP Proxy", version="1.0.0", lifespan=lifespan)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "server_id": engine.server_id,
            "upstream_url": upstream_url,
            "events_recorded": len(engine.events),
            "pinning_enabled": engine.pin_store is not None,
        }

    @app.post("/mcp")
    async def proxy_mcp(request: Request) -> Response:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error: invalid JSON."},
                },
            )

        if not isinstance(body, dict):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid JSON-RPC request object."},
                },
            )

        fwd_msg, err_resp = engine.inspect_client_message(body)
        if err_resp is not None:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content=err_resp,
                headers={"X-MCP-Gateway-Action": "block"},
            )

        client: httpx.AsyncClient = request.app.state.http_client
        forward_headers = {"Content-Type": "application/json", "Accept": "application/json"}
        for hdr in ("authorization", "mcp-session-id"):
            val = request.headers.get(hdr)
            if val:
                forward_headers[hdr] = val

        try:
            upstream_resp = await client.post(
                upstream_url,
                json=fwd_msg,
                headers=forward_headers,
            )
        except httpx.RequestError as exc:
            return JSONResponse(
                status_code=status.HTTP_502_BAD_GATEWAY,
                content={
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "error": {
                        "code": -32002,
                        "message": f"Upstream MCP server unreachable: {exc.__class__.__name__}",
                    },
                },
            )

        try:
            resp_json = upstream_resp.json()
        except ValueError:
            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                media_type=upstream_resp.headers.get("content-type", "application/json"),
            )

        if isinstance(resp_json, dict):
            safe_resp = engine.inspect_server_message(resp_json)
            return JSONResponse(
                status_code=upstream_resp.status_code,
                content=safe_resp,
            )

        return JSONResponse(status_code=upstream_resp.status_code, content=resp_json)

    return app


def build_engine(
    *,
    server_id: str,
    rules_path: str | Path = DEFAULT_RULES_PATH,
    pins_path: str | Path | None = DEFAULT_PINS_PATH,
    auto_pin_new: bool = True,
) -> MCPSecurityProxyEngine:
    loader = RuleLoader(rules_path)
    pin_store = ToolPinStore(pins_path) if pins_path is not None else None
    return MCPSecurityProxyEngine(
        server_id=server_id,
        rule_loader=loader,
        pin_store=pin_store,
        auto_pin_new=auto_pin_new,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="llm-sec-mcp-proxy",
        description="Transparent runtime security proxy for MCP (stdio & Streamable HTTP).",
    )
    sub = parser.add_subparsers(dest="mode", required=True)

    p_stdio = sub.add_parser("stdio", help="Wrap a local stdio MCP server subprocess.")
    p_stdio.add_argument("--server-id", default="default", help="Logical server ID for tool pinning.")
    p_stdio.add_argument("--rules", default=str(DEFAULT_RULES_PATH), help="Path to rules.yaml.")
    p_stdio.add_argument("--pins", default=str(DEFAULT_PINS_PATH), help="Path to tool pin store JSON.")
    p_stdio.add_argument(
        "--no-auto-pin",
        action="store_true",
        help="Reject unseen tools instead of auto-pinning on first sight.",
    )
    p_stdio.add_argument("command", nargs=argparse.REMAINDER, help="Target MCP server command after '--'.")

    p_http = sub.add_parser("http", help="Run a Streamable HTTP MCP security proxy.")
    p_http.add_argument("--upstream", required=True, help="Upstream MCP HTTP endpoint URL.")
    p_http.add_argument("--server-id", default="http-mcp", help="Logical server ID for tool pinning.")
    p_http.add_argument("--rules", default=str(DEFAULT_RULES_PATH), help="Path to rules.yaml.")
    p_http.add_argument("--pins", default=str(DEFAULT_PINS_PATH), help="Path to tool pin store JSON.")
    p_http.add_argument("--host", default="127.0.0.1", help="Bind host.")
    p_http.add_argument("--port", type=int, default=8100, help="Bind port.")
    p_http.add_argument("--no-auto-pin", action="store_true", help="Reject unseen tools.")

    p_pins = sub.add_parser("pins", help="Inspect or reset pinned MCP tool hashes.")
    p_pins.add_argument("--pins", default=str(DEFAULT_PINS_PATH), help="Path to tool pin store JSON.")
    p_pins.add_argument("--list", action="store_true", dest="list_pins", help="List pinned tool hashes.")
    p_pins.add_argument("--reset", metavar="SERVER_ID", help="Clear pinned hashes for a server.")

    args = parser.parse_args(argv)

    if args.mode == "pins":
        store = ToolPinStore(args.pins)
        if args.reset:
            removed = store.reset_server(args.reset)
            print(json.dumps({"reset": args.reset, "removed": removed}, ensure_ascii=False))
            return 0
        print(json.dumps(store.list_pins(), indent=2, ensure_ascii=False))
        return 0

    if args.mode == "stdio":
        cmd = list(args.command)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            parser.error("stdio mode requires a target MCP server command (e.g., -- python server.py)")
        engine = build_engine(
            server_id=args.server_id,
            rules_path=args.rules,
            pins_path=args.pins,
            auto_pin_new=not args.no_auto_pin,
        )
        return asyncio.run(run_stdio_proxy(cmd, engine=engine))

    if args.mode == "http":
        import uvicorn

        engine = build_engine(
            server_id=args.server_id,
            rules_path=args.rules,
            pins_path=args.pins,
            auto_pin_new=not args.no_auto_pin,
        )
        app = create_mcp_http_app(upstream_url=args.upstream, engine=engine)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
