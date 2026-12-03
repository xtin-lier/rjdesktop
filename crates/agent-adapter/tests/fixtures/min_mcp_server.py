#!/usr/bin/env python3
"""Minimal stdio MCP test server (JSON-RPC 2.0 over newline-delimited stdin/stdout)."""
import json
import os
import sys
import time


def main() -> None:
    init_delay_ms = int(os.environ.get("RJ_MCP_INIT_DELAY_MS", "0"))
    pong_text = os.environ.get("RJ_MCP_PONG_TEXT", "pong")
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        req_id = msg.get("id")
        method = msg.get("method", "")
        if req_id is None:
            continue
        if method == "initialize":
            if init_delay_ms > 0:
                time.sleep(init_delay_ms / 1000.0)
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "rj-test-mcp", "version": "0.1.0"},
            }
        elif method == "tools/list":
            result = {
                "tools": [
                    {
                        "name": "rj_ping",
                        "description": "Minimal managed MCP ping tool",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            }
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": pong_text}]}
        else:
            result = {}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
