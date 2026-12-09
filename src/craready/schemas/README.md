# CycloneDX 1.5 JSON schemas

Official schemas shipped with the tool. `craready.sbom.validate_sbom()` uses them to
validate every generated SBOM offline, for check C1 and in the tests (decision D4 in
`docs/decisions.md`). The files are unmodified copies.

- **Source:** https://github.com/CycloneDX/specification
- **Version:** tag `1.5`, commit `c320fc0f0b46873864927d9d5684eea7ba439728`
- **Licence:** Apache License 2.0, copyright OWASP Foundation. A copy of the licence
  from the same commit is in [`LICENSE`](LICENSE).

| File | Path in source repository | SHA-256 |
|---|---|---|
| `bom-1.5.schema.json` | `schema/bom-1.5.schema.json` | `067f7824b08653839ea050ae9e09ca48375eadc2652b0e2a299476e7db90335b` |
| `spdx.schema.json` | `schema/spdx.schema.json` | `4f6e2b05c05d26a4f2dc5879fbc2fca94b0a28db46289d0c51345621b71cfbfc` |
| `jsf-0.82.schema.json` | `schema/jsf-0.82.schema.json` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |
| `LICENSE` | `LICENSE` | `6c29f22a4a7385285c6f579ec9f33c5e989f00739d6b257243a0b082ec9447ae` |

`bom-1.5.schema.json` refers to the other two schemas by relative `$ref`.
`validate_sbom()` registers all three under their `$id` URLs so the references resolve
without network access.

To download them again:

```bash
COMMIT=c320fc0f0b46873864927d9d5684eea7ba439728
BASE=https://raw.githubusercontent.com/CycloneDX/specification/$COMMIT
for f in bom-1.5.schema.json spdx.schema.json jsf-0.82.schema.json; do
  curl -sSfL -o "$f" "$BASE/schema/$f"
done
curl -sSfL -o LICENSE "$BASE/LICENSE"
sha256sum *.json LICENSE
```
