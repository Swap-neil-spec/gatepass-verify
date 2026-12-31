# gatepass-verify

[![npm version](https://img.shields.io/npm/v/gatepass-verify.svg)](https://www.npmjs.com/package/gatepass-verify)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/node/v/gatepass-verify.svg)](https://nodejs.org)

Offline checks for authorization receipts. One file in, one verdict per record. No account, no network, no install step beyond `npx`.

Part of [GatePass](https://usegatepass.com), the fail-closed approval gate and Decision Record for AI agent actions. Source for the rest of GatePass is at [github.com/Swap-neil-spec/gatepass](https://github.com/Swap-neil-spec/gatepass).

## Quickstart (30 seconds)

```bash
npx gatepass-verify --sample
```

The command does not use the network. It checks a sample Keel permit shipped with the package, using a fixed clock of 2026-06-01T00:00:00Z, and prints one verdict per record. Exit 0 means every record is valid.

Example output:

```text
fixtures/keel/narrow.json
[1] Valid  keel-permit  22222222-2222-4222-8222-222222222222
    Permit decision allow passed the checks that were supplied.
    pass  fields  permit-v1 required fields are present
    pass  binding_request_hash  request bytes match binding_request_hash
    pass  expiry  expires at 2026-12-31T00:00:00Z
    pass  attenuation  root permit. No parent to compare.
    pass  revocation  no revocation event for this permit or its parents
[2] Valid  keel-permit  33333333-3333-4333-8333-333333333333
    Permit decision allow passed the checks that were supplied.
    pass  fields  permit-v1 required fields are present
    pass  binding_request_hash  request bytes match binding_request_hash
    pass  expiry  expires at 2026-12-31T00:00:00Z
    pass  attenuation  child authority is narrower than the parent under authority-envelope.v0
    pass  revocation  no revocation event for this permit or its parents
2 records, 2 valid
```

This tool checks a receipt you already have. It does not sit in front of a tool call, and it does not open a network connection.

To check your own file:

```bash
npx gatepass-verify path/to/receipt.json
npx gatepass-verify path/to/receipt.json --evidence
npx gatepass-verify path/to/receipt.json --evidence --json
```

`--evidence` prints what was approved, by whom, when, what ran, the verdict, and why. Add `--json` for the same bundle as JSON. The process still does not use the network.

Pass `--now` when you want a chosen verification clock. For a file you pass yourself, the default clock is the machine clock. For `--sample`, the default is the fixed clock above, unless you pass `--now`.

From a checkout of this repository, the same sample file is also at `fixtures/keel/narrow.json`.

## Why

An authorization receipt is only useful if anyone can check it later, without sending the file to the issuer. gatepass-verify reads one local file, detects the format or honors `--format`, and prints one verdict per record.

A Keel child permit that is broader than its parent is `widened`. A broken hash, signature, or argument binding is `tampered`. A signed `permit.revoked` event that covers a permit or its parent is `revoked`. A record past its expiry at the verification clock is `expired`. Input this tool cannot parse, or a format it does not implement, is `malformed`. The process exits 0 only when every record is `valid`. Other verdicts exit 2 through 6, in the order listed under Exit codes. A rejected file exits 1.

This package verifies the formats in the table below. Decision records use the profile documented in [docs/receipts.md](docs/receipts.md). Detail that does not fit this page, including what each parser refuses to treat as a pass, is in that file.

```mermaid
flowchart TD
  A[Receipt file] --> B[gatepass-verify]
  B --> C{Format}
  C -->|Keel Permit| D[Required fields, request binding, child attenuation, signed revocation, expiry]
  C -->|HAPS v0.4| E[Intent hash, audience, expiry, optional EdDSA]
  C -->|ACTION-v1| F[Canonical payload, embedded signature, optional args hash]
  C -->|AFR chain| G[Entry hashes, prev links, optional Ed25519]
  D --> H{Verdict}
  E --> H
  F --> H
  G --> H
  H -->|valid| I[Exit 0]
  H -->|tampered| J[Exit 2]
  H -->|revoked| K[Exit 3]
  H -->|widened| L[Exit 4]
  H -->|expired| M[Exit 5]
  H -->|malformed| N[Exit 6]
```

## Verdicts

| Code | Label | Meaning |
| --- | --- | --- |
| `valid` | Valid | Every check that was run passed. |
| `tampered` | Tampered | A hash, signature, or argument binding does not match. |
| `revoked` | Revoked | A signed revocation covers this record or its parent. |
| `widened` | Widened beyond mandate | A child authority is broader than its parent. |
| `expired` | Expired | The record is past its expiry at the verification clock. |
| `malformed` | Malformed | The input is unreadable, incomplete, or a format this tool does not implement. Unsupported input fails closed here. |

`ok` in the JSON result is true only when every record is `valid`.

## Exit codes

| Code | When |
| --- | --- |
| 0 | Every record is valid. |
| 1 | The file was rejected before verification (missing file, bad flag, empty input, or over the 1 MiB limit). |
| 2 | A record is tampered. |
| 3 | A record is revoked. |
| 4 | A record is widened beyond mandate. |
| 5 | A record is expired. |
| 6 | A record is malformed, or the format is unsupported. |

When several records fail, the exit code is the first match in this order: tampered, widened, revoked, expired, malformed.

## Formats

Interop below is experimental and implemented from the public spec. It is not a certification, and it is not a claim that a receipt was produced by the reference issuer.

| Format | Flag | Public source | What is checked | What is not checked |
| --- | --- | --- | --- | --- |
| Keel Permit | `keel-permit` | [draft-munoz-scitt-permit-profile-01](https://datatracker.ietf.org/doc/html/draft-munoz-scitt-permit-profile-01), [keel-permit](https://github.com/keelapi/keel-permit) comparator `authority-envelope.v0` | Permit v1 required fields. `binding_request_hash` against the supplied request bytes, after the published volatile-key and credential-key strip, using code-point canonical JSON. Child authority is equal to or narrower than the parent on the v0 set fields (`actions`, `tools`, `providers`, `models`, `data_classes`, `regions`) and `expires_at`. A wider child is `widened`. A signed `permit.revoked` event, Ed25519 over the hex SHA-256 of the canonical event, revokes that permit and its children. Expiry uses `--now` or the local clock. | COSE_Sign1. The permit object itself is not signed: permit v1 reserves `signature`. Linked-chain receipts, closure records, and transparency-log checkpoints. Comparator `work-action-authority.v2` and any envelope version other than `authority-envelope.v0`. Policy evaluation. The draft's illustrative hashes are not test vectors. |
| HAPS | `haps` | [iProov/HAPS](https://github.com/iProov/HAPS) experimental v0.4 | `intent_hash` over the supplied action intent (RFC 8785, SHA-256, base64url, `sha256:` prefix). The same check for `presentation_hash` when a signing view is supplied. `jti` is present. `aud` is present, and must match `--aud` when you pass it. `exp` against the verification clock. A changed action is `tampered`. An EdDSA compact JWS is checked only when you supply a public key. | Provider identity, biometric or liveness evidence, assurance policy, and single-use replay. Those need a provider, a factor, and stored `jti` state. No key means the provider signature is skipped and the result says so. Passing the hash does not show what a person saw. |
| ACTION-v1 | `action-v1` | [ACTION-v1](https://github.com/Aqta-ai/attestation-spec/blob/main/spec/ACTION-v1.md), [aqta.ai/action-v1](https://aqta.ai/action-v1) | Field set, `outcome` of `ALLOWED` or `BLOCKED`, hash shape, UTF-16 policy order, timestamp offset, and the Ed25519 signature over the canonical payload using the embedded public key. When `args` is supplied, `args_hash` is recomputed. `--key action-v1=<path>` pins that key. | Whether the action ran. The `agent` string is caller-asserted. Without a pin, a passing signature only shows that the embedded key signed the bytes. The published vectors do not include argument preimages, so those files skip the preimage check. |
| agent-flight-recorder | `afr` | [multiagent-flight-recorder](https://pypi.org/project/multiagent-flight-recorder/), [source](https://github.com/Mihirajmera/agent-flight-recorder) | Each JSONL entry's sequence, `prev` link, and SHA-256 over the canonical entry with `hash` and `sig` removed. Ed25519 signatures when `--key afr=<path>` is set. A hash or link break is `tampered`, and every later entry is `tampered`. A signed entry with no key is `malformed`. | Policy decisions, approval expiry, and OSCAL output. Truncation of a valid tail is not visible unless you keep the head elsewhere. This tool does not take an anchor. |
| AP2 mandate | `ap2` | [Agent authorization](https://ap2-protocol.org/ap2/agent_authorization/), [payment mandate](https://ap2-protocol.org/ap2/payment_mandate/), [checkout mandate](https://ap2-protocol.org/ap2/checkout_mandate/), [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901) | SD-JWT disclosure binding, ES256 hop signatures, `sd_hash` over the preceding hop, closed payment and checkout fields, published constraint types, exact `exp`, and a receipt reference when one is present. | Issuer JWKS and `x5c`. Cumulative budget and recurrence history. Decimal amount bounds. `checkout_jwt` merchant signatures. ISO mdoc. See [docs/receipts.md](docs/receipts.md). |
| Verifiable Intent | `verifiable-intent` | [Credential format v0.1](https://verifiableintent.dev/spec/credential-format/), [constraints](https://verifiableintent.dev/spec/constraints/) | Layer signatures that can be checked offline, `sd_hash`, mandate pairing, delegation `kid`, machine-checked constraints, and `exp` with the stated 300 second skew. | Issuer JWKS. `checkout_jwt` merchant signatures. Cumulative spend, occurrence counts, and nonce replay. See [docs/receipts.md](docs/receipts.md). |
| Decision record | `gatepass` | Profile `gatepass-decision-record` in [docs/receipts.md](docs/receipts.md) | Record signature, approved versus executed hashes, passkey or key mandate signature, scope and caps, chain links, and an in-file witness head. | A witness URL. Signature counters and attestation. Fields this tool does not know. A missing prefix of a chain whose head still matches. |

Pass `--format` to force one parser. The default detects the format and refuses input it does not recognize. `--evidence` prints the dispute bundle described above. The JSON form is schema `gatepass-verify.evidence.v1` in [schema/evidence.v1.json](schema/evidence.v1.json).

## JSON result

`--json` prints schema `gatepass-verify.result.v1` (version 1). The schema file is [`schema/result.v1.json`](schema/result.v1.json).

```json
{
  "schema": "gatepass-verify.result.v1",
  "version": 1,
  "ok": true,
  "records": [
    {
      "index": 0,
      "id": "22222222-2222-4222-8222-222222222222",
      "format": "keel-permit",
      "verdict": "valid",
      "label": "Valid",
      "checks": [
        { "name": "binding_request_hash", "ok": true, "detail": "request bytes match binding_request_hash" }
      ],
      "summary": "Permit decision allow passed the checks that were supplied."
    }
  ]
}
```

`checks[].ok` is `true`, `false`, or `null`. `null` means the check was skipped because the evidence was not supplied. A skip is not a pass.

## Library

```ts
import { verify, type VerifyResult } from "gatepass-verify";

const result: VerifyResult = verify(bytes, {
  now: new Date("2026-06-01T00:00:00Z"),
});
```

`verify` takes file contents, not a path. It does not read the filesystem or open a network connection.

## Fixtures

`fixtures/keel/narrow.json` is the file `--sample` checks. It is included in the published package. The other fixtures stay in the repository for tests and are not packed.

`fixtures/expected.json` is the file-to-verdict list the tests run.

Keel attenuation files in `fixtures/keel/` were built for this verifier from the public permit v1 and `authority-envelope.v0` rules. They are not Keel-published test vectors. The signing key is derived from a public string and is written into those files. Do not use it for a real record.

HAPS files under `fixtures/haps/published/` are the v0.4 canonicalization vectors from iProov/HAPS. `fixtures/haps/valid.json` wraps the published payment claims and action intent.

ACTION-v1 files under `fixtures/action/published/` are vectors from Aqta-ai/attestation-spec. `args-match.json` and `args-mismatch.json` are signed by the fixture key so the argument preimage can be checked.

`fixtures/afr/published/flight.jsonl` and `flight-tampered.jsonl` are the sample log published with agent-flight-recorder, checked with the public key published beside that log.

`fixtures/ap2/`, `fixtures/vi/`, and `fixtures/gatepass/` were written here from the public rules so the checks have something to run. They are not vendor test vectors. The signing keys are fixture keys. Do not use them for a real record. Rebuild them, after `npm run build`, with `npm run fixtures:mandates`.

## Limits

- Input over 1 MiB is rejected and the process exits 1.
- The verifier fails closed on unparseable input, unknown formats, missing parents, unknown envelope fields, and revocation events that do not verify.
- There is no clock inside a receipt. Pass `--now` when you want a reproducible expiry check. The default clock is the machine clock.
- Node.js 20 or newer.

## Development

```bash
npm ci
npm test
npm pack --dry-run
npm run smoke
```

`npm test` typechecks through the build, then runs the unit tests. `npm run smoke` packs a tarball, installs it in a clean directory, and runs the installed command against every fixture.

## Cite

See [CITATION.cff](CITATION.cff) for the citation file. The author name is Swapnil Rajkumar Gaikwad.

## Maintainer

Swapnil Rajkumar Gaikwad (Neil). Report a verification bypass to security@usegatepass.com.
