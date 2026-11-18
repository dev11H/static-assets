#!/usr/bin/env python3
"""Build, sign and check the signed static-assets manifest.

The Scomm app verifies manifest.json against the models-k1 public key it
carries (keys/models-k1.public.pem), so the canonical form below must match
the app's `ModelSignature.canonicalUnsignedManifestJson` exactly.

  build  <sources.json> <out-dir> <manifest-version> <mirror-base-url>
         Downloads every source url, checks it against Hugging Face's
         X-Linked-ETag when present, writes the files to <out-dir>/files/
         and an unsigned <out-dir>/manifest.unsigned.json. Each model gets
         its Hugging Face url plus a mirror under <mirror-base-url>.
  sign   <unsigned.json> <signed.json> <public-key.pem>
         Signs with the private key in $MODELS_K1 (a PEM, or JSON
         {"keyId": ..., "privateKey": PEM}) and verifies the result with
         the public key before writing it.
  check  <manifest.json> <public-key.pem>
         Verifies the signature, then downloads every url and mirror and
         compares size and sha256. Exits non-zero on any mismatch.

Needs Python 3.9+ and OpenSSL 3 on PATH; no third-party packages.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PAYLOAD_PREFIX = "scomm-static-assets-v1"
DEFAULT_KEY_ID = "models-k1"
ALLOWED_FILENAMES = {
    "encoder_model.onnx",
    "decoder_model.onnx",
    "tokenizer.json",
    "all-MiniLM-L6-v2.onnx",
}
ALLOWED_URL_PREFIXES = ("https://huggingface.co/",)
USER_AGENT = "scomm-static-assets-ci"


def canonical_json(value):
    """Sorted keys, compact separators: the app's ModelSignature.canonicalJson."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_unsigned(manifest):
    """The signed subset, built field by field like the app does."""
    models = sorted(manifest["models"], key=lambda m: m["id"])
    root = {
        "formatVersion": manifest["formatVersion"],
        "manifestVersion": manifest["manifestVersion"],
        "models": [],
    }
    if manifest.get("updated_at"):
        root["updated_at"] = manifest["updated_at"]
    for m in models:
        entry = {
            "bytes": m["bytes"],
            "filename": m["filename"],
            "id": m["id"],
            "kind": m["kind"],
            "sha256": m["sha256"].lower(),
            "url": m["url"],
        }
        if m.get("mirrors"):
            entry["mirrors"] = list(m["mirrors"])
        root["models"].append(entry)
    return canonical_json(root)


def signing_payload(key_id, manifest):
    digest = hashlib.sha256(canonical_unsigned(manifest).encode("utf-8")).hexdigest()
    return f"{PAYLOAD_PREFIX}\x00{key_id}\x00{digest}".encode("utf-8")


def fetch(url, dest=None, attempts=4):
    """GET url (following redirects); returns (sha256, size, headers)."""
    last = None
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=120) as resp:
                digest = hashlib.sha256()
                size = 0
                out = open(dest, "wb") if dest else None
                try:
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        digest.update(chunk)
                        size += len(chunk)
                        if out:
                            out.write(chunk)
                finally:
                    if out:
                        out.close()
                return digest.hexdigest(), size
        except (urllib.error.URLError, OSError) as exc:
            last = exc
            print(f"  attempt {attempt} failed for {url}: {exc}", file=sys.stderr)
            time.sleep(min(30, 2 ** attempt))
    raise SystemExit(f"[ERROR] could not download {url}: {last}")


def hf_linked_etag(url):
    """Hugging Face reports an LFS file's sha256 as X-Linked-ETag (no redirect)."""

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
    try:
        resp = opener.open(req, timeout=60)
        headers = resp.headers
    except urllib.error.HTTPError as exc:
        headers = exc.headers
    etag = (headers.get("X-Linked-ETag") or "").strip('"').lower()
    return etag if len(etag) == 64 else None


def build(sources_path, out_dir, manifest_version, mirror_base):
    sources = json.loads(Path(sources_path).read_text(encoding="utf-8"))
    out = Path(out_dir)
    files = out / "files"
    files.mkdir(parents=True, exist_ok=True)
    seen = set()
    models = []
    for src in sources["models"]:
        model_id, filename, url = src["id"], src["filename"], src["url"]
        if filename not in ALLOWED_FILENAMES:
            raise SystemExit(f"[ERROR] {model_id}: filename {filename} is not allowed by the app")
        if filename in seen:
            raise SystemExit(f"[ERROR] duplicate filename {filename}")
        seen.add(filename)
        if not url.startswith(ALLOWED_URL_PREFIXES):
            raise SystemExit(f"[ERROR] {model_id}: url must start with {ALLOWED_URL_PREFIXES}")
        if "/resolve/main/" in url:
            raise SystemExit(f"[ERROR] {model_id}: pin the url to a commit, not main")
        print(f"Downloading {model_id}: {url}")
        sha, size = fetch(url, files / filename)
        etag = hf_linked_etag(url)
        if etag and etag != sha:
            raise SystemExit(f"[ERROR] {model_id}: sha256 {sha} != Hugging Face {etag}")
        print(f"  {size} bytes, sha256 {sha}" + (" (matches Hugging Face)" if etag else ""))
        models.append({
            "id": model_id,
            "kind": src["kind"],
            "filename": filename,
            "url": url,
            "mirrors": [f"{mirror_base.rstrip('/')}/{filename}"],
            "sha256": sha,
            "bytes": size,
        })
    manifest = {
        "formatVersion": 2,
        "manifestVersion": manifest_version,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "models": models,
    }
    (out / "manifest.unsigned.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] wrote {out / 'manifest.unsigned.json'}")


def load_private_key():
    raw = os.environ.get("MODELS_K1", "").strip()
    if not raw:
        raise SystemExit("[ERROR] MODELS_K1 is not set")
    key_id, pem = DEFAULT_KEY_ID, raw
    if raw.startswith("{"):
        data = json.loads(raw)
        key_id = str(data.get("keyId") or DEFAULT_KEY_ID).strip()
        pem = str(data.get("privateKey") or "")
    pem = pem.replace("\\n", "\n").strip() + "\n"
    if "BEGIN" not in pem:
        raise SystemExit("[ERROR] MODELS_K1 must hold a PEM private key")
    return key_id, pem


def openssl(*args, data=None):
    result = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if result.returncode != 0:
        raise SystemExit(f"[ERROR] openssl {' '.join(args)}: {result.stderr.decode(errors='replace')}")
    return result.stdout


def verify_signature(manifest, public_pem_path):
    key_id = manifest.get("signatureKeyId")
    if manifest.get("signatureAlgorithm") != "Ed25519" or not key_id:
        return False
    payload = signing_payload(key_id, manifest)
    with tempfile.TemporaryDirectory() as tmp:
        payload_path = Path(tmp) / "payload"
        sig_path = Path(tmp) / "sig"
        payload_path.write_bytes(payload)
        sig_path.write_bytes(base64.b64decode(manifest["signature"]))
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", public_pem_path,
             "-rawin", "-in", str(payload_path), "-sigfile", str(sig_path)],
            capture_output=True,
        )
        return result.returncode == 0


def sign(unsigned_path, signed_path, public_pem_path):
    manifest = json.loads(Path(unsigned_path).read_text(encoding="utf-8"))
    key_id, pem = load_private_key()
    with tempfile.TemporaryDirectory() as tmp:
        key_path = Path(tmp) / "key.pem"
        key_path.write_text(pem, encoding="utf-8")
        os.chmod(key_path, 0o600)
        payload_path = Path(tmp) / "payload"
        payload_path.write_bytes(signing_payload(key_id, manifest))
        signature = openssl("pkeyutl", "-sign", "-inkey", str(key_path), "-rawin", "-in", str(payload_path))
    manifest["signatureKeyId"] = key_id
    manifest["signatureAlgorithm"] = "Ed25519"
    manifest["signature"] = base64.b64encode(signature).decode("ascii")
    if not verify_signature(manifest, public_pem_path):
        raise SystemExit("[ERROR] signature does not verify with the committed public key; "
                         "MODELS_K1 is not the models-k1 private key")
    Path(signed_path).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] signed {signed_path} with {key_id}")


def check(manifest_path, public_pem_path):
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    problems = []
    if not verify_signature(manifest, public_pem_path):
        problems.append("signature does not verify")
    for m in manifest["models"]:
        for url in [m["url"], *m.get("mirrors", [])]:
            sha, size = fetch(url)
            ok = sha == m["sha256"] and size == m["bytes"]
            print(f"{'OK  ' if ok else 'FAIL'} {m['id']}: {url}")
            if not ok:
                problems.append(f"{m['id']}: {url} gave {size} bytes sha256 {sha}")
    if problems:
        print("\n".join(f"[ERROR] {p}" for p in problems), file=sys.stderr)
        raise SystemExit(1)
    print("[OK] every file matches the signed manifest")


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    cmd, args = argv[1], argv[2:]
    if cmd == "build" and len(args) == 4:
        build(*args)
    elif cmd == "sign" and len(args) == 3:
        sign(*args)
    elif cmd == "check" and len(args) == 2:
        check(*args)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
