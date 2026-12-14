"""Build a fresh offline tarball and compare an outside consumer with the compiled signer."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
SDK = ROOT / "sdk"
TARGET = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
SIGNER = TARGET / "release/zk-ace-signer"


def run(cwd, *args):
    result = subprocess.run(args, text=True, stdout=subprocess.PIPE, cwd=cwd, timeout=120, umask=0o022)
    if result.returncode:
        raise RuntimeError(result.stdout)
    return result.stdout


def require(condition, label):
    if not condition:
        raise ValueError(label)


def check(root, output=None):
    producer = root / "producer"
    consumer = root / "consumer"
    consumer.mkdir()
    producer.mkdir()
    require((SDK / "LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes(), "SDK license drift")
    for name in ["package.json", "package-lock.json", "tsconfig.json", "README.md", "LICENSE"]:
        shutil.copyfile(SDK / name, producer / name)
    for name in ("src", "examples"):
        shutil.copytree(SDK / name, producer / name)
    # npm preserves read permissions from the input tree. Normalize only
    # disposable copies, before linking dependencies, to keep pack reproducible.
    for file in producer.rglob("*"):
        if file.is_file():
            file.chmod(0o644)
    deps = (SDK / "node_modules").resolve()
    (producer / "node_modules").symlink_to(deps)
    meta = json.loads((producer / "package.json").read_text())
    lock = json.loads((producer / "package-lock.json").read_text())
    require(meta["version"] == lock["version"] == lock["packages"][""]["version"], "version mismatch")
    require(meta["license"] == lock["packages"][""]["license"] == "MIT", "license mismatch")
    run(producer, "npm", "pack", "--offline", "--pack-destination", str(root))
    package, = root.glob("*.tgz")
    modules = consumer / "node_modules"
    scope = modules / "@zkace"
    scope.mkdir(parents=True)
    examples = {"package/examples/offline.mts", "package/examples/verify.mjs"}
    with tarfile.open(package) as tar:
        members = tar.getmembers()
        items = {member.name for member in members}
        require(len(items) == len(members) and all(m.isfile() and m.mode == 0o644 for m in members),
                "expected unique, regular, readable package files (0644)")
        expected = {"package/package.json", "package/README.md", "package/LICENSE"} | examples | {
            "package/dist/" + src.stem + ext for src in (SDK / "src").glob("*.ts") for ext in (".js", ".d.ts")
        }
        require(items == expected, "unexpected package contents " + str(items ^ expected))
        tar.extractall(scope, filter="data")
    (scope / "package").rename(scope / "sdk")
    (modules / "viem").symlink_to(deps / "viem")
    shutil.copyfile(scope / "sdk/examples/offline.mts", consumer / "offline.mts")
    run(consumer, deps / ".bin/tsc", "--strict", "--target", "ES2022", "--module", "NodeNext",
        "--moduleResolution", "NodeNext", "offline.mts")
    cases = json.loads(run(consumer, "node", "offline.mjs"))
    shutil.copyfile(scope / "sdk/examples/verify.mjs", consumer / "verify.mjs")
    shutil.copytree(ROOT / "vault-app/public/wasm", consumer / "static/wasm")
    vectors = consumer / "vectors"
    vectors.mkdir()
    for filename in ("commitment.hex", "sig_nonce0.hex"):
        shutil.copyfile(ROOT / "contracts/test/fixtures/sphincs" / filename, vectors / filename)
    print(run(consumer, "node", "verify.mjs", "static", "vectors").strip())
    require(len(cases) == 5, "missing consumer vectors")
    file = consumer / "request.json"
    for case in cases:
        request = case["request"]
        file.write_text(json.dumps(request))
        got = json.loads(run(consumer, SIGNER, "inspect-request", file))
        require(got["schema"] == "zkace-request-inspection/1" and got["signed"] is False, "inspection contract")
        require(got["requestSchema"] == request["schema"] == "zkace-signing-request/2", "request version")
        for name in ["kind", "authEpoch", "zkNonce", "digest", "vaultAddress"]:
            require(got[name] == request.get(name), "mismatched " + name)
        require(got["signerInput"] == case["signerInput"], "different signer input for " + request["kind"])
    file.write_text(json.dumps(dict(cases[0]["request"], schema="unsupported")))
    bad = subprocess.run([SIGNER, "inspect-request", file], cwd=consumer, capture_output=True, timeout=10)
    require(bad.returncode != 0 and b"Unsupported signing request schema" in bad.stderr, "unexpected schema accepted")
    data = package.read_bytes()
    print("Package SHA-256", sha256(data).hexdigest())
    if output:
        with output.open("xb") as handle:
            handle.write(data)
    print(f"PASS {package.name} ({len(items)} files), strict NodeNext consumer, 5 signer vectors and unsupported version rejection.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Retain the tested tarball at a new local file path")
    args = parser.parse_args()
    if args.output and (args.output.exists() or args.output.is_symlink()):
        parser.error("Output already exists")
    with tempfile.TemporaryDirectory(prefix="zkace-package-") as temp:
        check(Path(temp), args.output)
