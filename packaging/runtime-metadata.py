"""Collect installed package notices and hash the persistent runtime."""
import hashlib
import importlib.metadata
from pathlib import Path
import shutil
import sys
import sysconfig

root = Path(sys.argv[1])
runtime = root / "usr/priv-manager"
licenses = runtime / "licenses"
for name in ("fastapi", "uvicorn", "pyyaml", "pyinstaller", "pydantic", "pydantic-core",
             "starlette", "anyio", "h11", "click", "typing-extensions",
             "annotated-types", "typing-inspection", "annotated-doc",
             "opentelemetry-api", "idna"):
    distribution = importlib.metadata.distribution(name)
    for entry in distribution.files or []:
        if ".dist-info/" not in str(entry):
            continue
        source = Path(distribution.locate_file(entry))
        if source.is_file():
            target = licenses / str(entry)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
source = Path(sysconfig.get_path("stdlib")) / "LICENSE.txt"
if not source.exists():
    raise SystemExit("Python LICENSE.txt missing")
licenses.mkdir(parents=True, exist_ok=True)
shutil.copy2(source, licenses / "Python-LICENSE.txt")
digest = hashlib.sha256()
for path in sorted(runtime.rglob("*")):
    if path.is_file():
        digest.update(str(path.relative_to(root)).encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
(root / "build-id").write_text(digest.hexdigest() + "\n")
