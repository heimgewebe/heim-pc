#!/usr/bin/env -S python3 -I
"""Read-only text advice via the installed Heimgewebe client. No billing operations."""
import fcntl
import hashlib
import subprocess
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


ORIGIN = "https://platform.openai.com"
OVERVIEW = ORIGIN + "/settings/organization/billing/overview"
PAYMENTS = "Payment methods Add or change payment method"
LINKED = "Diese Organisation ist mit „Personal account“ auf ChatGPT verknüpft."
NO_PAYMENT = "Füge Zahlungsdaten hinzu, um die Abrechnung einzurichten, bevor du Credits kaufst."


def free_overview(labels):
    required = ("Free trial", "API credit balance", "Add payment details",
                "ChatGPT subscription linked", NO_PAYMENT)
    if (not all(labels.count(label) == 1 for label in required)
            or sum(label.startswith(LINKED) for label in labels) != 1
            or any(re.search(r"auto.?recharge|auto.?top.?up|pay.?as.?you.?go|"
                             r"automatische.? aufladung|paid plan|buy credits", label, re.I)
                   for label in labels)):
        return False
    offset = labels.index("API credit balance") + 1
    amount = labels[offset] if offset < len(labels) else ""
    return bool(amount and re.fullmatch(r"(?:[0-9]+,[0-9]{2}\s*\$|\$[0-9]+\.[0-9]{2})", amount)
                and re.search("[1-9]", amount))


def verify_session(semantic, worker):
    """One foreground proof. No persisted observation or caller-supplied verdict."""
    def call(operation, **kwargs):
        start = int(time.time())
        result = semantic(worker_id=worker, operation=operation, timeout_seconds=6, **kwargs)
        page = result["observation"]
        if (result["ok"] is not True or result["worker_id"] != worker
                or page["worker_id"] != worker
                or not re.fullmatch(r"bsid2_[a-f0-9]{64}", page["snapshot_id"])
                or type(page["observed_at_unix"]) is not int
                or not start <= page["observed_at_unix"] <= time.time()):
            raise ValueError("unverified browser response")
        return page

    def read():
        page = call("observe", observation_filter={"role": "text", "expected_origin": ORIGIN})
        coverage = page["text_coverage"]
        if (page["ready_state"] != "complete" or coverage["truncated"] is not False
                or coverage["unverified"] != 0 or not coverage["inspected"]):
            raise ValueError("incomplete billing view")
        labels = [el["name"] for el in page["elements"] if el["role"] == "text"]
        if labels.count("Personal") != 1 or "Billing" not in labels:
            raise ValueError("wrong organization or page")
        return page["snapshot_id"], labels

    # Start on the explicitly delegated Personal overview only. Never authorize
    # inference from the already-open document, even if it looks current.
    _, initial = read()
    if initial.count("API credit balance") != 1:
        return False
    page = call("observe")
    link, = [el for el in page["elements"] if el["role"] == "link" and el["name"] == PAYMENTS]
    call("act", snapshot_id=page["snapshot_id"], action_kind="activate", element_id=link["element_id"])
    time.sleep(1)  # One render interval after each full navigation, no polling.
    methods_id, methods = read()
    # Full navigation forces a new document instead of reusing SPA state.
    page = call("observe")
    call("act", snapshot_id=page["snapshot_id"], action_kind="navigate", navigation_target=OVERVIEW)
    time.sleep(1)
    overview_id, overview = read()
    return (methods_id != overview_id and "Payment methods" in methods
            and methods.count("You have not started a billing plan yet") == 1
            and free_overview(overview))


# The active Nix package owns the audited browser interface. Its child receives
# neither the advice prompt nor credentials. Only the decision leaves the child.
PROBE = """
import runpy, sys
from grabowski_workers import grabowski_browser_worker_semantic
verify = runpy.run_path(sys.argv[1])["verify_session"]
if verify(grabowski_browser_worker_semantic, sys.argv[2]) is True:
    print("verified")
"""


def on_demand():
    worker = os.environ.get("HEIMGEWEBE_BILLING_WORKER", "")
    if not re.fullmatch("[a-f0-9]{20}", worker):
        return False
    env = {"HOME": str(Path.home()), "PATH": "/run/current-system/sw/bin:/usr/bin:/bin",
           "LANG": "C.UTF-8"}
    options = dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                   stderr=subprocess.DEVNULL, env=env, check=True)
    try:
        # Parallel requests must not interleave browser actions.
        with open(__file__, "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            unit = subprocess.run(["/run/current-system/sw/bin/systemctl", "show",
                                   "grabowski-operator.service", "--property=ExecStart",
                                   "--value", "--no-pager"], timeout=3, **options)
            package = re.fullmatch(
                r"\{ path=(/nix/store/[a-z0-9]{32}-grabowski-operator-[A-Za-z0-9._+-]+)"
                r"/bin/grabowski-operator ; argv\[\]=[^\n]+", unit.stdout.decode().strip())
            if not package:
                return False
            result = subprocess.run([package[1] + "/bin/python3", "-I", "-B", "-c", PROBE,
                                     str(Path(__file__).resolve()), worker], timeout=90, **options)
            return result.stdout == b"verified\n"
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def main(args):
    if args not in (["doctor"], ["advise"]):
        raise SystemExit("Expected doctor or advise, text on stdin")
    home = Path.home()
    if args == ["doctor"]:
        check(home)
        print(json.dumps({"client_verified": True, "billing_verification": "on_demand"}))
        return 0
    prompt = sys.stdin.read(16001)
    if not prompt.strip() or len(prompt) > 16000:
        raise SystemExit("Expected 1–16000 characters")
    # Validate after stdin, then recheck after browser I/O. Execute exactly
    # the bytes verified by the final check.
    check(home)
    eligible = on_demand()
    source = check(home)
    client = {"__name__": "heimgewebe_transport"}
    exec(compile(source, "<verified transport>", "exec"), client)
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
