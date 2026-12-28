# CLI and inspection contract

Core version: 0.5.3. Report schema: 1.0. Policy: `same-origin-v1.0.1-2026-09-r2`.

## Commands

```sh
# No network by default, including key discovery
agent-card-scanner verify agent-card.json --url https://agent.example/card.json --format text

# Read a generated JSON card from stdin
cat agent-card.json | agent-card-scanner verify - --url https://agent.example/card.json --format text

# Keys chosen by the caller, never replaced by an embedded jku
agent-card-scanner verify agent-card.json --url https://agent.example/card.json --jwks public-jwks.json --require-signature

# Explicit opt-in to same-origin key retrieval
agent-card-scanner verify agent-card.json --url https://agent.example/card.json --network

# Published host: tries the current well-known path, then the legacy path
agent-card-scanner check agent.example --format text

# An explicit URL with a path/query is inspected exactly, regardless of extension
agent-card-scanner check https://agent.example/agents/quote/card --format json

# Review a public partner card with keys selected by your team
agent-card-scanner check https://partner.example/card --jwks partner-public-jwks.json --require-signature
```

Use `node src/cli.mjs` from a checkout, or install the tagged package from GitHub as described in the README. Node.js 22+; no runtime dependencies or API keys. All diagnostics and remediation text are English. `--help` and `--version` are available without network access.

`check` supports your deployed agents and already-public third-party agents without enrollment or proof of domain ownership. It retrieves card/key documents only, without calling declared agent tasks or authentication endpoints. Re-run the command after deployment or key rotation; each run is a point-in-time observation. There is no built-in scheduler, alert service or automatic comparison of runs.

Single-card options: `--format json|text` (default `json`), `--fail-on critical|high|medium|low|none` (default `high`), `--require-signature`, `--jwks <file>`. Local `verify` also accepts `--url` (required) and `--network`.

Flags may precede or follow the target after the command. Unknown flags, repeats, missing values, extra targets and invalid enum/range values are errors. Prefix a filename beginning with `-` with `./`.

The `verify` target `-` means standard input, read until EOF. It accepts at most 512 KiB of UTF-8 bytes, including whitespace, and rejects invalid encoding, duplicate members, excessive depth and non-finite numbers just like file input. An empty pipe is invalid JSON (exit 2). Input is never echoed on errors. `check -` is invalid usage. `--jwks` still names a local file; use `./-` to name a file literally called `-`.

## Exit and output semantics

| Code | Meaning | Output |
| --- | --- | --- |
| 0 | Inspection completed and the selected policy passed | One report on stdout |
| 1 | Inspection completed and the selected policy failed | One report on stdout |
| 2 | Invalid CLI input, invalid local card/JSON, or invalid public JWKS | One JSON error on stderr; empty stdout |
| 3 | Operation incomplete: unreadable file, fetch failure, inaccessible/non-card remote response | One JSON error on stderr; empty stdout |

Expected errors never print a stack or the raw input. JSON is the default even when piped. `--format text` is for people; do not parse its prose. A pass means only that this run met the selected threshold. `--fail-on none` disables finding-based failure. `--require-signature` independently requires at least one accepted verification. A malformed extra signature can fail the finding threshold even when another signature verifies; the report identifies each signature by index.

Findings classified `advisory` do not fail a threshold. `spec` means a documented standard-derived check; `policy` means this scanner's chosen verification/security policy. Severity does not certify exploitability. This release checks core field presence/types and selected card declarations, not the full A2A schema or all cross-field constraints.

Interface URL checks parse the URL rather than matching a text prefix. `AC-URL-001` identifies malformed or empty absolute URLs, embedded credentials, fragments, whitespace, and backslashes. `AC-TLS-001` identifies a parsed non-HTTPS protocol. HTTPS schemes are case-insensitive. These findings include the source JSON pointer (`path`); text output displays it as `At:`. Invalid URL evidence omits the raw value to avoid exposing credentials. Duplicate declarations retain separate locations. Interface endpoints are never contacted by these checks. The absolute HTTPS expectation is described in the [A2A v1.0.1 AgentInterface definition](https://github.com/a2aproject/A2A/blob/v1.0.1/specification/a2a.proto); the additional exclusions are scanner policy.

## JSON report

The schema is in [../schemas/inspection.schema.json](../schemas/inspection.schema.json). Top-level fields:

| Field | Purpose |
| --- | --- |
| `schemaVersion` | Report contract version; additive fields may appear within a major version |
| `tool` | Name and exact tool version |
| `policy` | Policy version, failure threshold, signature requirement and key-resolution mode |
| `target` | Redacted publication URL, display name, shape generation, SHA-256 of the complete input card serialized with JCS |
| `status` / `decision` | Completed inspection versus its pass/fail outcome |
| `blockingRuleIds` / `signatureRequiredFailed` | Why the selected policy failed |
| `signatures` | Independent `unsigned`, `valid`, `invalid`, `rejected`, or `unresolved` results; accepted key thumbprint/source when available; optional profile-mismatch `diagnostic` |
| `findings` | Stable ID, severity, category, evidence, remediation and limitation; signature findings include a JSON pointer |
| `coverage` / `limitation` | What was checked, canonicalization profile, and explicit untested areas |
| `discovery` | Present for a published-card check: source, attempt count and `retrievedAt` (UTC receipt time of the card response; key retrieval may finish later) |

Consumers must ignore unknown additive fields. Do not derive identity from display names. Report URLs remove user information, query contents and fragments; they are not replay URLs. Reports can still contain sensitive publisher-supplied text, endpoint paths and key identifiers, so treat them as private artifacts unless reviewed. The input card and private keys are never included by default. The CLI does not upload reports. Optional usage events are described below.

`target.url` is the final card URL after redirects and sets the origin for remote key lookup. `target.sha256` identifies the complete parsed card under JCS. Together with `discovery.retrievedAt`, these describe the inspected snapshot, not an expiry or a continuing assertion about the live service. Earlier schema 1.0 reports may omit the additive retrieval time; consumers must display unknown freshness rather than inventing a timestamp. A changed digest alone is not an actionable regression; compare policy versions and findings before drawing conclusions.

## Signature and key policy

- A2A v1 camelCase cards use field-presence/default rules based on upstream v1.0.1, then JCS. Required and explicitly optional defaults remain. Extension `params` and unknown JSON are retained. v0.x/other shapes use raw-card JCS with `signatures` excluded. Unknown future semantics and full proto reconstruction are not certified.
- If a v1 signature fails that profile but verifies over raw-card JCS with an already-selected compatible key, `diagnostic.code` is `RAW_JCS_ONLY`. This explains a serialization-profile mismatch; status remains `invalid`, `AC-SIG-001` remains blocking at the default threshold, and it cannot satisfy `--require-signature`. No additional key URLs or alternative trust sources are used. The diagnostic's nested key metadata is evidence for the alternative profile only, not an accepted key result.
- Supported key families: ES256/P-256, ES384/P-384, ES512/P-521, EdDSA or Ed25519 with Ed25519, and RS/PS256/384/512 with RSA 2048–8192 bits. Keys must agree with declared `alg`, `use`, and `key_ops` when present.
- At most eight signatures and 32 keys; strict base64url and protected-header JSON; unsupported `crit`, `b64`, embedded `jwk`, `x5u` and `x5c` are rejected. Policy-relevant unprotected fields and duplicate protected/unprotected members are rejected.
- With `--jwks`, only the supplied public keys are used, even if empty or unmatched. A cross-origin `jku` is still rejected under the chosen policy; callers must reconfigure the card or key publication rather than silently relax trust.
- CLI and library entry points reject non-array key lists, non-object entries, more than 32 keys, and private/symmetric key material with `INVALID_JWKS` (exit 2 in the CLI). For public inspections this validation occurs before retrieval. A structurally accepted public key can still be unusable for the declared algorithm; that remains an unresolved verification result.
- Remote `jku` must share the card's exact HTTPS origin, including port. Every redirect retains that boundary. Sibling subdomains are distinct; the approximate domain table used for advisory host comparisons does not grant key trust.
- `valid` verifies integrity with the selected key; it does not prove that a named organization owns it. No independent expiration/revocation registry is consulted. Caller key governance remains necessary.

## Network bounds

Each retrieval has an 8-second total deadline including DNS, redirects and body; 512 KiB body cap; at most three redirects. The transport requests identity encoding and rejects compressed responses. It checks all DNS addresses, pins a checked IP in the HTTPS connection, retains TLS hostname verification, and does not use environment proxy settings. Only global/public addresses under a conservative policy are accepted; special-purpose and transition ranges are rejected. A multi-signature check can take longer than one retrieval budget.

## Migration from core 0.3.1

Core 0.4.0 keeps report schema 1.0 and the signature payload profile, and revises the inspection policy identifier to `same-origin-v1.0.1-2026-09-r2`. Previously accepted malformed interface URLs and wrong-typed optional interface declarations can now fail; uppercase HTTPS schemes no longer produce a false TLS failure. Library callers supplying malformed key arrays or private keys now receive `INVALID_JWKS` rather than an unresolved/unsigned report or a type error. Rerun source cards before comparing policy outcomes. The stdin command and interface JSON pointers are additive.

## Compare card updates locally

```sh
agent-card-scanner compare before.json after.json --format text
agent-card-scanner compare before.json after.json --fail-on none > comparison.json
```

Version 0.5.0 adds an offline comparison. Default exit 1 means covered declarations changed and need review; 0 means no covered changes; 2 is invalid/unsupported input; 3 is a file operation failure. `--fail-on none` changes only the review exit, never input errors. It cannot use URLs, stdin, keys or `--network`. Both files are strict UTF-8 JSON with a 512 KiB limit, no duplicate members, finite numbers and at most 64 nesting levels.

Profile `a2a-card-changes-1` compares v0.3.0 JSON cards or v1.0 camelCase cards (same generation only). It requires typed comparison fields, unique skill IDs, known security-scheme shapes and defined requirement references. Arrays are limited to 256 entries; media-type lists to 64 strings of at most 256 characters. It is not a full schema validator. Interface addresses must be absolute HTTP(S) URLs; other address forms and cross-generation migrations require manual review.

Covered: skill IDs and effective input/output modes; interface URL/binding/protocol version/tenant/preference; card and skill authentication requirements; security-scheme definitions; advertised capabilities. Skill order, mode order and OR-alternative/AND-member/scope order are ignored. v0.3 omitted preferred transport defaults to JSONRPC. In v1, omitted/empty repeated skill modes inherit defaults; an explicitly empty v0.3 skill mode list is retained. Skill authentication declarations are compared separately from card requirements; the tool does not infer tightening, weakening or a runtime authorization result.

Extensions and custom fields are compared opaquely and flagged for manual review. Their values and scheme definitions are omitted from exports. Metadata (name, description, version, provider, documentation/icon URLs), skill tags/examples and signatures are excluded. Versions appear as context only. URL user information, queries and fragments are redacted after comparison, so a secret-only URL change still triggers review. Other identifiers, scopes and paths remain; review exports before sharing.

JSON output is a separate `kind: "agent-card-comparison"` report with profile, before/after generation and version context, decision, changes and limitation. Every change has area, kind, before/after JSON pointers, evidence and a next action. `no-covered-changes` is not a safety or compatibility certificate; no agent is contacted and signatures are not verified.

Library API: `compareCardJson(beforeText, afterText)` and `renderComparison(report)` from the package export. Text inputs retain strict duplicate-member and size checks. The private service uses this same pure module in its browser-only `/compare` page. Local comparisons are not automatically included in pilot activation counts.

Profile references: [A2A v0.3.0](https://a2a-protocol.org/v0.3.0/specification/) and [A2A v1.0.1 proto](https://github.com/a2aproject/A2A/blob/v1.0.1/specification/a2a.proto). The profile is deliberately narrower than accepting every protobuf-JSON spelling.

## Optional usage reports

Set `AGENTCOLLUSION_SCANNER_USAGE=1` only if you consent to sending CLI usage statistics. This enables a network request even for local commands. Unset the variable or set `DO_NOT_TRACK=1` to disable reporting. Delete `.agentcollusion-scanner_cli-usage-v1` in your home directory to reset the ID. The CLI replaces the ID on the next opted-in run after 90 days.

After parsing a command, the CLI posts a start event and then success or failure to `https://agentcollusion.ai/downloads/usage`. Without a download code, each request contains exactly `product` (scanner_cli), `visitor` (random 128-bit ID), `consent` (v1) and `event`. A completed check with policy findings or a comparison requiring review counts as success. Input and execution errors after parsing count as failure. Delivery is best effort and does not change the exit code. The server keeps the first occurrence per event, ID and UTC day over a 90-day window for [usage and repeat-use statistics](https://agentcollusion.ai/privacy#usage).

### Optional download linking

If you opted in on the official download page and want to link these runs
to that download, set `AGENTCOLLUSION_SCANNER_LINK` to your private 32-character
lowercase hexadecimal code alongside `AGENTCOLLUSION_SCANNER_USAGE=1` for the
CLI process. Both settings are required on every run you want to link.
The CLI adds the code (`link`), consent version (`linkConsent` = `v1`) and
package version (`linkVersion`) to start and outcome reports so AgentCollusion
can measure first runs and repeat use after download. The CLI does not save
or print your code. Keep it out of shell history, shared logs and repositories.
Unset `AGENTCOLLUSION_SCANNER_LINK` to stop sending the code, or set `DO_NOT_TRACK=1`
to turn off all reports.
