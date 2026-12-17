#!/usr/bin/env -S python3 -I
"""Read-only text advice via the installed Heimgewebe client. No billing operations."""
import hashlib
import json
import os
from pathlib import Path
import stat
import re
import sys
import time

# Private transport contains host-specific routing IDs. It exports functions
# only. The installed command is a symlink to this single decision point.
CLIENT_HASH = "05b9e77777162bf5d0860b8399086cdd81dfc3c5f0408900f6d0b86afff5c883"


def check(home):
    policy = json.loads((home / ".config/heimgewebe/operator-entry.v1.json").read_text())["costPolicy"]
    if (policy["objective"] != "zero_incremental_cost"
            or type(policy["defaultBudgetUsd"]) is not int or policy["defaultBudgetUsd"] != 0
            or policy["requireHardBudget"] is not True
            or policy["billingStateMustBeVerifiedBeforeInference"] is not True
            or policy["unknownBillingState"] != "block"
            or not {"prepaid_credit_purchase", "auto_top_up", "pay_as_you_go",
                    "metered_api_key_usage", "subscription_purchase_or_upgrade",
                    "soft_budget_above_zero"}.issubset(policy["forbidden"])):
        raise ValueError("unsafe cost policy")
    path = home / ".local/lib/heimgewebe/openai_transport.py"
    if path.resolve() != path or path.parent.stat().st_mode & 0o022:
        raise ValueError("unsafe transport path")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        info = os.fstat(src.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o177 or info.st_size > 65536):
            raise ValueError("unsafe transport")
        source = src.read(65537)
    if hashlib.sha256(source).hexdigest() != CLIENT_HASH:
        raise ValueError("unverified transport")
    return source


def has_sources(evidence):
    refs = evidence.get("source")
    worker = evidence.get("worker_id")
    return (isinstance(worker, str) and re.fullmatch(r"[a-f0-9]{20}", worker) is not None
            and isinstance(refs, list) and len(refs) == 2 and refs[0] != refs[1]
            and all(isinstance(ref, str) and re.fullmatch(r"bsid2_[a-f0-9]{64}", ref)
                    for ref in refs))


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
                and has_sources(evidence)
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
    if args == ["doctor"]:
        check(home)
        print(json.dumps({"client_verified": True, "recent_free_plan": recent_free_plan(home)}))
        return 0
    prompt = sys.stdin.read(16001)
    if not prompt.strip() or len(prompt) > 16000:
        raise SystemExit("Expected 1–16000 characters")
    # stdin may have blocked for hours. Verify policy and execute only the
    # bytes we just verified, without a second path lookup.
    source = check(home)
    client = {"__name__": "heimgewebe_transport"}
    exec(compile(source, "<verified transport>", "exec"), client)
    eligible = recent_free_plan(home)
    reply = client["answer" if eligible else "subscription"](prompt)
    if not isinstance(reply, str) or not reply.strip():
        raise SystemExit("No provider answer")
    print(reply)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:] or ["advise"]))
    except (OSError, KeyError, ValueError, TypeError, IndexError):
        sys.exit("Provider or cost policy unavailable")
