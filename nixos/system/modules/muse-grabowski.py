"""Only the dedicated Muse gateway may authorize or execute host operations."""
import http.client
import json
import os
import sys
import uuid
from functools import partial
from pathlib import Path

from musegadget import config, identity, tls
from musegadget.executor import error, ok
from musegadget.service import Service, run_service


def spec(description, **fields):
    return {"description": description, "timeout_ms": 45000, "optional": {},
            "required": {k: {"type": "string", "description": v} for k, v in fields.items()}}


COMMANDS = {
    "grabowski.status": spec("Read Grabowski health and version."),
    "grabowski.friction_summary": spec("Read recent operator friction counts."),
    "grabowski.friction_record": spec("Record one real connector failure. Never retry automatically.",
                                     symptom="Observed failure without secrets or private data, max 240 characters."),
}


def gateway(command, params):
    token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "gateway").read_text().strip()
    if not token:
        raise ValueError("Missing credential")
    request_id = uuid.uuid4().hex
    arguments = {"user_intent": "Muse Linux Device SDK via Grabowski",
                 "reason": "Muse device command " + command, **params}
    body = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": command.replace(".", "_"), "arguments": arguments}}
    conn = http.client.HTTPConnection("127.0.0.1", 18191, timeout=35)
    try:
        conn.request("POST", "/mcp", json.dumps(body), {
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
            "Authorization": "Bearer " + token})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Gateway rejected request")
        raw = response.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("Response too large")
        text = raw.decode()
        packet = json.loads(next((line[5:] for line in text.splitlines()
                                  if line.startswith("data:")), text))
        if packet.get("id") != request_id or packet.get("error"):
            raise ValueError("Unconfirmed request")
        result = packet["result"]
        if result.get("isError"):
            raise ValueError("Tool failed")
        return result.get("structuredContent") or json.loads(result["content"][0]["text"])
    finally:
        conn.close()


class Grabowski:
    def specs(self, **metadata):
        return COMMANDS

    def run(self, command, params, timeout_ms=None):
        if command not in COMMANDS or not isinstance(params, dict) or set(params) != set(COMMANDS[command]["required"]):
            return error("Unsupported command or arguments")
        if timeout_ms is not None and timeout_ms < 36000:
            return error("Insufficient command deadline")
        try:
            if command == "grabowski.status":
                data = gateway(command, {"view": "evidence"})
                return ok({"healthy": data["healthy"], "release": data["runtime"]["release_id"]})
            if command == "grabowski.friction_summary":
                data = gateway(command, {"limit": 10})
                return ok({"returned": data["returned"], "by_kind": data["by_kind"]})
            symptom = params["symptom"]
            if not isinstance(symptom, str) or not symptom.strip() or len(symptom) > 240 or not symptom.isprintable():
                return error("Invalid symptom")
            data = gateway(command, {"kind": "connector_transport", "surface": "connector",
                                     "operation": "muse-linux", "symptom": symptom})
            if data["recorded"] is not True:
                raise ValueError("Not confirmed")
            return ok({"event_id": data["event_id"]})
        except Exception:
            return error("Outcome unknown. Check Grabowski before any further action.")


def main():
    if os.geteuid() == 0:
        raise SystemExit("Use the dedicated unprivileged service")
    tls.client_context()
    token = config.sdk_token(Path(os.environ["CREDENTIALS_DIRECTORY"]))
    if not token:
        raise SystemExit("SDK token required")
    if sys.argv[1:] == ["pair"]:
        from musegadget.pair import PairOutcome, pair
        os.environ[config.SDK_TOKEN_ENV] = token
        result = pair(on_open=lambda window: print(window.ble_name, flush=True))
        if result.outcome is not PairOutcome.PAIRED:
            raise SystemExit(result.outcome.name)
    elif sys.argv[1:] == ["run"]:
        if config.pairing_problem(config.load_json(config.PAIRING_FILE)):
            raise SystemExit("Pairing required")
        run_service(identity.load_or_create(), Grabowski(), token,
                    make_service=partial(Service, guide=None, display_name="Heim-PC Grabowski"))
    else:
        raise SystemExit("Expected pair or run")


if __name__ == "__main__":
    main()
