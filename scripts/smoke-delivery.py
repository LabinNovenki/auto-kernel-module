"""Smoke-test the published MCP executable and save its actual tool schemas."""
import argparse
import json
import os
from pathlib import Path
import queue
import subprocess
import threading
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    output = args.directory / "evidence/package-smoke"
    output.mkdir(parents=True, exist_ok=True)
    executable = args.directory / "mcp/KernelDBG.Mcp.Server.exe"
    env = dict(os.environ, KERNELDBG_MCP_INSTANCE_MUTEX="KernelDBG.DeliverySmoke." + uuid.uuid4().hex)
    replies = queue.Queue()
    with (output / "mcp-stderr.log").open("w", encoding="utf-8") as errors:
        process = subprocess.Popen([str(executable.resolve())], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=errors, text=True, encoding="utf-8", env=env)
        def read_lines():
            for line in process.stdout:
                replies.put(line)
        threading.Thread(target=read_lines, daemon=True).start()
        def send(value):
            process.stdin.write(json.dumps(value) + "\n")
            process.stdin.flush()
        def receive(request_id):
            while True:
                response = json.loads(replies.get(timeout=15))
                if response.get("id") == request_id:
                    if "error" in response:
                        raise RuntimeError(response["error"])
                    return response["result"]
        try:
            send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "delivery-smoke", "version": "1.0"}}})
            initialized = receive(1)
            assert initialized["serverInfo"]["version"] == "1.1.0", initialized
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tools = receive(2)
            names = {tool["name"] for tool in tools["tools"]}
            assert {"kerneldbg_job_" + suffix for suffix in ("start", "status", "events", "export", "cancel", "repair")} <= names
            trace_events = next(tool for tool in tools["tools"] if tool["name"] == "kerneldbg_trace_session_events")
            assert "cursor" in trace_events["inputSchema"]["properties"]
            (output / "mcp-tools.json").write_text(json.dumps(tools, indent=2, ensure_ascii=False), encoding="utf-8")
            report = {"server": initialized["serverInfo"], "tool_count": len(names), "six_job_tools": True, "trace_cursor_schema": True}
            (output / "mcp-smoke.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(json.dumps(report))
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)


if __name__ == "__main__":
    main()
