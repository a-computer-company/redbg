#!/usr/bin/env python3
"""Serve a redbg tool manifest over MCP stdio.

This file knows nothing about redbg. It reads the manifest `redbg mcp` prints and does what
it says: build a command line from a JSON object of arguments, run it, hand back the output.
Adding a redbg command means regenerating the manifest, not touching this.

    redbg mcp > redbg-tools.json
    python3 run-manifest.py redbg-tools.json

Or let it generate one on the fly, which is what a client config should do so the manifest
can never be stale:

    python3 run-manifest.py --from /usr/local/bin/redbg
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

# How much of a command's output to return. Disassembling ten thousand instructions is a
# legitimate request; pasting all of it into a model's context is not, so it is cut with a
# note saying so rather than silently.
MAX_OUTPUT = 60_000
TIMEOUT_SECONDS = 900

# The binary the last `*_info` call named, so later tools can default to it.
opened: str | None = None


def load_manifest(argv: list[str]) -> dict:
    if len(argv) >= 3 and argv[1] == "--from":
        done = subprocess.run([argv[2], "mcp"], capture_output=True, text=True, check=True)
        return json.loads(done.stdout)
    if len(argv) >= 2:
        return json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    raise SystemExit("usage: run-manifest.py <manifest.json> | --from <path-to-redbg>")


MANIFEST = load_manifest(sys.argv)
TOOLS = {t["name"]: t for t in MANIFEST["tools"]}


def build(tool: dict, params: dict) -> tuple[list[str], str | None]:
    """Turn a JSON object into a command line, exactly as the manifest describes."""
    global opened
    invoke = tool["invoke"]
    argv = [MANIFEST["command"], *invoke["argv"]]

    for name in invoke["positional"]:
        value = params.get(name)
        if value is None and name == "binary":
            value = opened
        if value is None:
            return [], f"`{name}` is required"
        if name == "binary" and not Path(str(value)).exists():
            return [], f"No such file: {value}"
        argv.append(str(value))

    switches = set(invoke.get("switches", []))
    for name, flag in invoke["flags"].items():
        value = params.get(name)
        if value is None or value == "":
            continue
        if name in switches:
            if value:
                argv.append(flag)
        else:
            argv.extend([flag, str(value)])

    if invoke.get("json"):
        argv.append("--json")
    return argv, None


def call(name: str, params: dict) -> dict:
    global opened
    tool = TOOLS.get(name)
    if tool is None:
        return {"content": [{"type": "text", "text": f"No such tool: {name}"}], "isError": True}

    argv, why = build(tool, params)
    if why:
        return {"content": [{"type": "text", "text": why}], "isError": True}
    try:
        # A list, never a shell string: nothing here reaches a shell, so a path with a
        # space in it is a path with a space in it and nothing more.
        done = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT_SECONDS)
    except FileNotFoundError:
        return {
            "content": [{"type": "text", "text": f"not found: {MANIFEST['command']}"}],
            "isError": True,
        }
    except subprocess.TimeoutExpired:
        return {
            "content": [{"type": "text", "text": f"{name} timed out after {TIMEOUT_SECONDS}s"}],
            "isError": True,
        }

    if done.returncode != 0:
        detail = (done.stderr or done.stdout).strip() or f"exit {done.returncode}"
        return {"content": [{"type": "text", "text": detail}], "isError": True}

    if name.endswith("_info") and params.get("binary"):
        opened = str(params["binary"])

    text = done.stdout.strip() or "(no output)"
    if len(text) > MAX_OUTPUT:
        text = text[:MAX_OUTPUT] + (
            f"\n\n... cut at {MAX_OUTPUT} characters. Narrow the request — a filter, a "
            "smaller count, or one function — to see the rest."
        )
    return {"content": [{"type": "text", "text": text}]}


def handle(message: dict):
    method = message.get("method")
    if method == "initialize":
        asked = (message.get("params") or {}).get("protocolVersion")
        return {
            # Echo the client's version: a server that insists on its own stops working
            # when the specification moves.
            "protocolVersion": asked or "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": MANIFEST["name"], "version": MANIFEST["version"]},
            "instructions": MANIFEST.get("instructions", ""),
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {
            "tools": [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "inputSchema": t["inputSchema"],
                }
                for t in MANIFEST["tools"]
            ]
        }
    if method == "tools/call":
        params = message.get("params") or {}
        return call(params.get("name", ""), params.get("arguments") or {})
    if method and method.startswith("notifications/"):
        return None
    raise LookupError(method)


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        request_id = message.get("id")
        try:
            result = handle(message)
        except LookupError as e:
            reply = {"jsonrpc": "2.0", "id": request_id,
                     "error": {"code": -32601, "message": f"Method not found: {e}"}}
        except Exception as e:  # noqa: BLE001 - one bad call must not end the session
            reply = {"jsonrpc": "2.0", "id": request_id,
                     "error": {"code": -32603, "message": str(e)}}
        else:
            if result is None or request_id is None:
                continue
            reply = {"jsonrpc": "2.0", "id": request_id, "result": result}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
