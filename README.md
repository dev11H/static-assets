# static-assets

A public repo holding signed json files for approved static assets supported
by scomm.ai: the on-device voice (Moonshine) and Semantic Search (MiniLM)
models.

The app reads one URL, hardcoded in it:

```
https://github.com/scomm-public/static-assets/releases/latest/download/manifest.json
```

It verifies the manifest's Ed25519 signature against the `models-k1` public
key it also carries (`keys/models-k1.public.pem` here), then downloads each
file from its Hugging Face URL, falling back to the mirror copy in the same
release. A file is used only if its size and SHA-256 match the manifest. The
app also ships the manifest it was built with, for when GitHub is unreachable.

No Scomm server is involved: the files live on Hugging Face and GitHub.

## Files

| Path | What it is |
|------|------------|
| `sources.json` | The models: id, kind, file name and a Hugging Face URL **pinned to a commit**. No hashes; CI computes them. |
| `keys/models-k1.public.pem` | Public key the app trusts. CI refuses to publish a manifest that does not verify with it. |
| `scripts/manifest.py` | `build` (download, hash, mirror), `sign` and `check`. Python 3 + OpenSSL 3, no packages. |
| `.github/workflows/publish.yml` | On a change to `sources.json` (or by hand): build, sign, publish a release and check it. |
| `.github/workflows/check.yml` | Weekly: checks that every URL and mirror still serves the signed bytes. |

## Changing a model

1. Find the Hugging Face commit: `https://huggingface.co/api/models/<owner>/<repo>` → `sha`.
2. Edit `sources.json` with a URL like
   `https://huggingface.co/<owner>/<repo>/resolve/<commit>/<path>`. CI refuses
   `resolve/main`, which changes whenever the model owner pushes.
3. Push to `main`. **Publish signed manifest** downloads the files, records
   their size and SHA-256 (and checks them against Hugging Face's own hash),
   uploads mirror copies, signs and publishes release `manifest-<date>.<run>`
   as latest.

File names must be ones the app accepts: `encoder_model.onnx`,
`decoder_model.onnx`, `tokenizer.json`, `all-MiniLM-L6-v2.onnx`.

## Signing key

Secret `MODELS_K1` holds the `models-k1` Ed25519 private key, either as a PEM
(`-----BEGIN PRIVATE KEY-----`) or as JSON
`{"keyId": "models-k1", "privateKey": "<PEM>"}`. Never commit it.

Signed payload (UTF-8, no trailing newline):

```
scomm-static-assets-v1 \0 <signatureKeyId> \0 <sha256 of canonical manifest>
```

The canonical manifest is compact JSON with sorted keys, models sorted by
`id`, containing only `formatVersion`, `manifestVersion`, `updated_at` and,
per model, `bytes`, `filename`, `id`, `kind`, `mirrors`, `sha256`, `url`. It
must match the app's `ModelSignature.canonicalUnsignedManifestJson`.
