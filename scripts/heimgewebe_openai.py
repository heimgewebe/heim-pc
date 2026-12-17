"""Read-only text advice via the installed Heimgewebe client. No billing operations."""
import hashlib
import json
import os
from pathlib import Path
import stat
import runpy
import sys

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


def main(args):
    if args not in (["doctor"], ["advise"]):
        raise SystemExit("Expected doctor or advise, text on stdin")
    home = Path.home()
    path = check(home)
    if args == ["doctor"]:
        print(json.dumps({"client_verified": True, "billing_checked": False}))
        return 0
    prompt = sys.stdin.read(16001)
    if not prompt.strip() or len(prompt) > 16000:
        raise SystemExit("Expected 1–16000 characters")
    # The locator never constitutes billing evidence. Without a trusted live
    # balance source, use only the client's existing subscription route.
    client = runpy.run_path(str(path))
    reply = client["subscription"](prompt)
    if not isinstance(reply, str) or not reply.strip():
        raise SystemExit("No subscription answer")
    print(reply)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, KeyError, ValueError, TypeError):
        sys.exit("Provider or cost policy unavailable")
