#!/usr/bin/env -S python3 -I
"""Read-only text advice via the installed Heimgewebe client. No billing operations."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

# Private transport contains host-specific routing IDs. It exports functions
# only. The installed command is a symlink to this single decision point.
CLIENT_HASH = "05b9e77777162bf5d0860b8399086cdd81dfc3c5f0408900f6d0b86afff5c883"

# This entry point also ships standalone. Tests pin parity with Assist.
SECRET = re.compile(
    r"sk-[\w-]{15,}|gh[pousr]_\w{15,}|github_pat_|-----BEGIN [\w ]*PRIVATE KEY|"
    r"authorization\s*:\s*bearer|(?:password|passwd|secret|api[_-]?key|token)['\"]?\s*[:=]\s*\S|"
    r"://[^/\s]+:[^/\s]+@|\x00", re.I)


def check(home):
    policy = json.loads((home / ".config/heimgewebe/operator-entry.v1.json").read_text())["costPolicy"]
    if (policy["objective"] != "zero_incremental_cost"
            or type(policy["defaultBudgetUsd"]) is not int or policy["defaultBudgetUsd"] != 0
            or policy["requireHardBudget"] is not True
            or policy["billingStateMustBeVerifiedBeforeInference"] is not True
            or policy["priorBudgetAuthorizationsCarryForward"] is not False
            or policy["humanAuthorizationRequiredForAnyNonzeroIncrementalCost"] is not True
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
    # This exception belongs only to the pinned Personal Responses transport.
    # Older contracts or a disabled route stay on the included subscription.
    direct = policy.get("billingVerificationExceptions") == {
        "openaiPersonalResponses": "provider_quota_then_subscription"
    }
    return source, direct


def main(args):
    if args not in (["doctor"], ["advise"]):
        raise SystemExit("Expected doctor or advise, text on stdin")
    home = Path.home()
    if args == ["doctor"]:
        _, direct = check(home)
        print(json.dumps({"client_verified": True, "billing_probe": False,
                          "route": "responses_then_subscription" if direct else "subscription"}))
        return 0
    prompt = sys.stdin.read(16001)
    if not prompt.strip() or len(prompt) > 16000:
        raise SystemExit("Expected 1–16000 characters")
    if len(prompt.encode()) > 32768 or SECRET.search(prompt):
        raise SystemExit("Input too large, binary or potentially confidential")
    # The pinned transport already handles credit_balance_exhausted. Never
    # retry ambiguous failures or issue an extra request to check the balance.
    source, direct = check(home)
    client = {"__name__": "heimgewebe_transport"}
    exec(compile(source, "<verified transport>", "exec"), client)
    reply = client["answer" if direct else "subscription"](prompt)
    if not isinstance(reply, str) or not reply.strip():
        raise SystemExit("No provider answer")
    print(reply)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:] or ["advise"]))
    except (OSError, KeyError, ValueError, TypeError, IndexError):
        sys.exit("Provider or cost policy unavailable")
