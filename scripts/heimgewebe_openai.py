"""Read-only text advice via the installed Heimgewebe client. No billing operations."""
import hashlib
import json
import os
from pathlib import Path
import stat
import runpy
import sys
import time

CLIENT_HASH = "a91e59d14ca911a48cc124329a6e589bec7f5191b0b824851ba2f77ba3812ba2"


def check(home):
    policy = json.loads((home / ".config/heimgewebe/operator-entry.v1.json").read_text())["costPolicy"]
    if (policy["objective"] != "zero_incremental_cost"
            or policy["defaultBudgetUsd"] != 0
            or policy["unknownBillingState"] != "block"
            or not {"prepaid_credit_purchase", "auto_top_up", "pay_as_you_go",
                    "metered_api_key_usage"}.issubset(policy["forbidden"])):
        raise ValueError("unsafe cost policy")
    path = home / ".local/bin/heimgewebe-openai"
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o022 or path.resolve() != path
            or hashlib.sha256(path.read_bytes()).hexdigest() != CLIENT_HASH):
        raise ValueError("unverified client")
    return path


def recent_free_plan(home):
    # This is bounded operator evidence, never authority to manage billing.
    path = home / ".local/state/heimgewebe/personal-billing.json"
    try:
        if path.resolve() != path or path.parent.stat().st_mode & 0o022:
            return False
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as src:
            info = os.fstat(src.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_size > 4096):
                return False
            evidence = json.load(src)
        if not isinstance(evidence, dict):
            return False
        seen = evidence.get("observed_at_unix")
        return (type(seen) is int and 0 <= time.time() - seen < 86400
                and evidence.get("client_sha256") == CLIENT_HASH
                and evidence.get("organization") == "Personal"
                and evidence.get("plan") == "Free trial"
                and evidence.get("subscription_linked") is True
                and evidence.get("payment_plan") is False
                and evidence.get("origin") == "https://platform.openai.com")
    except (OSError, ValueError, RecursionError):
        return False


def main(args):
    if args not in (["doctor"], ["advise"]):
        raise SystemExit("Expected doctor or advise, text on stdin")
    home = Path.home()
    path = check(home)
    eligible = recent_free_plan(home)
    if args == ["doctor"]:
        print(json.dumps({"client_verified": True, "recent_free_plan": eligible}))
        return 0
    prompt = sys.stdin.read(16001)
    if not prompt.strip() or len(prompt) > 16000:
        raise SystemExit("Expected 1–16000 characters")
    client = runpy.run_path(str(path))
    reply = client["answer" if eligible else "subscription"](prompt)
    if not isinstance(reply, str) or not reply.strip():
        raise SystemExit("No provider answer")
    print(reply)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, KeyError, ValueError, TypeError):
        sys.exit("Provider or cost policy unavailable")
