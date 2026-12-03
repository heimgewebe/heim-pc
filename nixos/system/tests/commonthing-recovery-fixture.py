from pathlib import Path
import subprocess, sys, os, importlib.util, gzip, hashlib, json
from datetime import datetime, timezone, timedelta
source=Path("/etc/recovery-test-source").resolve()
spec=importlib.util.spec_from_file_location("fixture",source/"scripts/ci/tests/test_verify_production_hold_release.py")
fmod=importlib.util.module_from_spec(spec);spec.loader.exec_module(fmod)
f=fmod.ExternalRecoveryEvidenceTests();f.setUp()
root=f.root
keys=Path("/persist/secrets/commonthing-recovery")
receipt=Path("/var/lib/heim-pc-restic-recovery-probe/commonthing-artifact-proof.json")
output=Path("/var/lib/commonthing-recovery-output/recovery-bundle.json")
def sha(b): return hashlib.sha256(b).hexdigest()
# All credentials below are freshly generated inside the disposable test VM.
# The receiver invokes the actual upstream root adoption CLI, not a mock.
if sys.argv[1]=="prepare-transport":
    import pwd
    import shutil
    os.umask(0o077)
    for name in ("alex",):
        user=pwd.getpwnam(name)
        directory=Path(user.pw_dir)/".ssh"
        directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        os.chown(directory,user.pw_uid,user.pw_gid)
        directory.chmod(0o700)
    alex=pwd.getpwnam("alex")
    remote=alex
    local=Path(alex.pw_dir)/".ssh"
    private=local/"recovery-test-key"
    subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(private)],check=True)
    public=private.with_suffix(".pub").read_text().strip()
    host_public=Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
    (local/"known_hosts").write_text("127.0.0.1 "+" ".join(host_public[:2])+"\n")
    (local/"config").write_text(
        "Host commonserver\n  HostName 127.0.0.1\n  User alex\n"
        +"  IdentityFile "+str(private)+"\n  StrictHostKeyChecking yes\n"
    )
    for item in local.iterdir():
        os.chown(item,alex.pw_uid,alex.pw_gid)
        item.chmod(0o600)
    auth=Path(remote.pw_dir)/".ssh/authorized_keys"
    auth.write_text('restrict,command="/etc/recovery-test-ssh-command" '+public+"\n")
    auth.chmod(0o600)
    os.chown(auth,remote.pw_uid,remote.pw_gid)
    Path("/etc/weltgewebe").mkdir(mode=0o700,exist_ok=True)
    print("SYNTHETIC SSH RECEIVER READY")
    sys.exit(0)
if sys.argv[1]=="verify-import":
    target=Path("/etc/weltgewebe/production-external-recovery.json")
    record=json.loads(target.read_bytes())
    assert record["bundle"].encode()==output.read_bytes()
    assert target.stat().st_uid==0 and target.stat().st_mode & 0o777==0o600
    evidence=fmod.verifier.read_external_recovery_evidence(Path("/etc"))
    assert evidence["operator_adopted"] is True
    assert evidence["source_authenticated"] is False
    assert not Path("/etc/weltgewebe/production-hold-release.json").exists()
    assert not Path("/etc/weltgewebe/production-routine-release.json").exists()
    assert not Path("/etc/weltgewebe/production-recovery-signer.json").exists()
    print("SYNTHETIC SSH ADOPTION: exact native evidence persisted, no release")
    sys.exit(0)
if sys.argv[1]=="negative-transport":
    import shutil
    from unittest.mock import patch
    spec=importlib.util.spec_from_file_location("transport","/etc/recovery-transport.py")
    transport=importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)
    raw=transport.read_bundle()
    ssh=shutil.which("ssh")
    bundle=json.loads(raw)
    tampered=dict(bundle,postgres_receipt="unverified")
    try:
        transport.deliver(json.dumps(tampered).encode(),ssh)
    except transport.TransportError:
        pass
    else:
        raise AssertionError("tampered real SSH import accepted")
    digest=sha(raw)
    good={"status":"evidence_adopted","operator_adopted":True,"source_authenticated":False,"release_authorized":False,"bundle_sha256":digest}
    for response in (
        dict(good,bundle_sha256="0"*64),
        dict(good,operator_adopted=False),
        dict(good,source_authenticated=True),
        dict(good,release_authorized=True),
        dict(good,status="accepted"),
    ):
        with patch.object(transport.subprocess,"run",return_value=subprocess.CompletedProcess([],0,json.dumps(response).encode())):
            try:
                transport.deliver(raw,ssh)
            except transport.TransportError:
                pass
            else:
                raise AssertionError("false acknowledgement accepted")
    for invalid in (b'{"schema_version":1,"schema_version":1}',b"x"*65537):
        with patch.object(transport.subprocess,"run") as call:
            try:
                transport.deliver(invalid,ssh)
            except transport.TransportError:
                pass
            else:
                raise AssertionError("invalid input accepted")
            call.assert_not_called()
    print("SYNTHETIC SSH ADOPTION: tamper and false acknowledgement refused")
    sys.exit(0)
if sys.argv[1]=="verify":
    bundle=fmod.verifier._decode_recovery_json(output.read_bytes(),65536)
    result=fmod.verifier._validate_recovery_bundle(bundle,archive_root=root,now=None)
    assert result["restic_evidence_kind"]=="commonthing.restic-artifact-restore.v2"
    assert bundle["restic_receipt"].encode()==receipt.read_bytes()
    print("SYNTHETIC VM: exact root observation and real PG restore")
    sys.exit(0)
assert sys.argv[1] in ("normal","slow")
os.umask(0o077)
keys.mkdir(parents=True,exist_ok=True)
keys.chmod(0o700)
if not (keys/"age-identity").exists():
    subprocess.run(["age-keygen","-o",str(keys/"age-identity")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
now=datetime.now(timezone.utc)
stamp=lambda n:(now-timedelta(hours=n)).strftime("%Y-%m-%dT%H:%M:%SZ")
f.name="weltgewebe-postgres-"+now.strftime("%Y%m%dT%H%M%SZ")
tables=fmod.verifier._EXTERNAL_TABLES.split(",")
sql="\n".join(f"CREATE TABLE public.{n} (id integer PRIMARY KEY); INSERT INTO public.{n} VALUES (1);" for n in tables)
if sys.argv[1]=="slow": sql+="\nSELECT pg_sleep(60);"
payload=gzip.compress((sql+"\n").encode())
recipient=subprocess.check_output(["age-keygen","-y",str(keys/"age-identity")],text=True).strip()
cipher=subprocess.run(["age","--encrypt","--recipient",recipient],input=payload,capture_output=True,check=True).stdout
f.plain=sha(payload);f.cipher=sha(cipher)
records=f.native_records();del records["postgres_receipt"]
for key,updates in (("age_manifest",{"created_at":stamp(4),"bytes":str(len(cipher))}),("plaintext_manifest",{"created_at":stamp(4),"bytes":str(len(payload))}),("pull_receipt",{"pulled_at":stamp(3)})):
    fields=fmod.verifier._recovery_kv(records[key]);fields.update(updates);records[key]=f.kv(fields)
restic=json.loads(records["restic_receipt"])
restic.update(snapshot_created_at=stamp(2),observed_at=stamp(1),source_latest_age_pull_receipt_sha256=sha(records["pull_receipt"]))
source_names={"latest-pull.receipt":"pull_receipt",f.name+".age.sha256.manifest":"age_manifest",f.name+".sha256.manifest":"plaintext_manifest"}
for item in restic["restored_files"]:
    name=Path(item["archive_path"]).name
    data=cipher if name==f.name+".sql.gz.age" else records[source_names[name]]
    item.update(bytes=len(data),sha256=sha(data))
records["restic_receipt"]=json.dumps(restic).encode()
root.mkdir(parents=True,exist_ok=True)
(root/"receipts").mkdir(exist_ok=True)
(root/(f.name+".sql.gz.age")).write_bytes(cipher)
(root/(f.name+".age.sha256.manifest")).write_bytes(records["age_manifest"])
(root/(f.name+".sha256.manifest")).write_bytes(records["plaintext_manifest"])
(root/"receipts"/(f.name+".pulled-synthetic.receipt")).write_bytes(records["pull_receipt"])
(root/"latest-pull.receipt").write_bytes(records["pull_receipt"])
receipt.parent.mkdir(parents=True,exist_ok=True);receipt.parent.chmod(0o755)
receipt.write_bytes(records["restic_receipt"]);receipt.chmod(0o644)
print("SYNTHETIC FIXTURE READY",sha(records["restic_receipt"]))
