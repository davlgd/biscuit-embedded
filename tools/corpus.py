"""Extract only test tokens, public verification data and expectations from the pinned archive."""
from pathlib import Path
import hashlib
import tarfile
import json
import sys

archive = Path(sys.argv[1])
if hashlib.sha256(archive.read_bytes()).hexdigest() != "b98389a2e862dbf5439960e340fe708aee319e6eacaa360b4426afb1cc859f6e":
    raise ValueError("unexpected biscuit-auth archive")
out=Path("tests/v7")
out.mkdir(exist_ok=True)
with tarfile.open(archive) as src:
    def data(name):
        return src.extractfile("biscuit-auth-7.0.0/"+name).read()
    (out/"LICENSE").write_bytes(data("LICENSE"))
    test=json.loads(data("samples/samples.json"))
    (out/"root.pub").write_bytes(bytes.fromhex(test["root_public_key"]))
    ids=[]
    for i,t in enumerate(test["testcases"],1):
        (out/f"{i}.bc").write_bytes(data("samples/"+t["filename"]))
        ids.append(",".join(next(iter(t["validations"].values()))["revocation_ids"]))
    (out/"ids.txt").write_text("\n".join(ids)+"\n")
