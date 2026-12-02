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
output=Path("/var/lib/commonthing-recovery-output/signed-envelope.json")
def sha(b): return hashlib.sha256(b).hexdigest()
if sys.argv[1]=="verify":
    pub=subprocess.check_output(["ssh-keygen","-y","-f",str(keys/"signing-key")],text=True).split()
    envelope=fmod.verifier._decode_recovery_json(output.read_bytes(),131072)
    result=fmod.verifier._verify_signed_recovery_envelope(envelope,signer={"public_key":" ".join(pub[:2])},archive_root=root,now=None,ssh_keygen="ssh-keygen")
    assert result["source_authenticated"] is True and result.get("release_authorized", False) is False
    assert json.loads(envelope["bundle"])["restic_receipt"].encode()==receipt.read_bytes()
    print("SYNTHETIC VM: exact root observation, real PG restore and signature authenticated")
    sys.exit(0)
assert sys.argv[1] in ("normal","slow")
os.umask(0o077)
keys.mkdir(parents=True,exist_ok=True)
keys.chmod(0o700)
if not (keys/"age-identity").exists():
    subprocess.run(["age-keygen","-o",str(keys/"age-identity")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(keys/"signing-key")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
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
