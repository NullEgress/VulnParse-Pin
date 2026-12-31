# Troubleshooting

This guide helps diagnose and resolve common runtime, permission, cache, CLI, GitOps overlay, VEX, HTTP workbench, MCP, and TUI issues in VulnParse-Pin **v2.3.0**.

## Fast Triage Flow

1. Run with `--log-level INFO` or `DEBUG` to inspect phase execution.
2. Check your workspace defaults with `vpp init --check` and `vpp config show`.
3. Confirm your `.vpp.db` and cache paths contain no symlinks or world-writable permissions.
4. Run `vpp intel status` to verify local feed/SQLite cache age, freshness, integrity, and recommended next steps.
5. Confirm input format, file size (`--allow-large`), and `vpp verify` output paths.

---

## Actionable Fail-Closed Diagnostics (`VPP_*`) Quick Reference

When VulnParse-Pin stops a command to protect your data or accuracy, it prints a sanitized diagnostic with three parts: the error code, **Why blocked**, and an exact **Fix** command.

| Error Code | Plain-English Cause | Exact Recovery |
| --- | --- | --- |
| `VPP_ENCODING_BOMLESS_UTF16` | Windows/PowerShell exported UTF-16LE/BE XML without a Byte Order Mark (BOM). | Convert to UTF-8: `iconv -f UTF-16LE -t UTF-8 <file> -o <file>.utf8.xml` (Linux/macOS) or `Get-Content -Raw <file> \| Set-Content -Encoding utf8 <file>.utf8.xml` (PowerShell). |
| `VPP_XML_FORBIDDEN_CONSTRUCT` | XML contains `<!ENTITY>`, internal DTD subsets, `SYSTEM`/`PUBLIC` external DTDs, oversized prolog, or disallowed encoding. | Re-export clean XML/SARIF without DTD/ENTITY declarations (or strip the `<!DOCTYPE>`/`<!ENTITY>` header) and re-run `vpp scan`. |
| `VPP_OVERLAY_DUPLICATE_ID` | Two YAML files in `assets.d/` or `decisions.d/` define conflicting entries with the same ID. | Keep one authoritative definition for that ID (or rename one ID) in the named fragment files and retry. |
| `VPP_OVERLAY_SYMLINK_REJECTED` | A symlink appeared inside `assets.d/`, `decisions.d/`, or a referenced config/DB path. | Replace the symlink with a regular file copy (`cp --dereference <path> <path>.tmp && rm <path> && mv <path>.tmp <path>`). |
| `VPP_OCC_CONFLICT` | File changed on disk after your digest/ETag was read (HTTP `409 Conflict` or `--expected-sha256` mismatch). | In `vpp gui`, click **Reload Latest State** (edits preserved) and resubmit; in CLI, review changes and re-run `vpp defer` with the updated `--expected-sha256` (or `--expected-sha256 absent` if the file does not exist yet). |
| `VPP_HANDOFF_ASSET_MISSING` | One or more target assets from a handoff disappeared from the follow-up scan (`UNVERIFIED_ASSET_MISSING`). | Disappearing hosts are not proven patched. Confirm reachability and scanner scope, re-scan missing hosts, and check `vpp assets audit --db .vpp.db`. |
| `VPP_VEX_CONFLICT_OVERRIDE` | Vendor VEX `not_affected` claim conflicts with active CISA KEV, BOD 26-04 `P1`, or active DAST/exploit evidence. | Finding stays active and a ledger event is recorded. Inspect it in `vpp gui` (Finding Inspector) or `vpp verify <runmanifest.json>`, or record a signed `vpp defer`. |
| `VPP_OFFLINE_INTEL_CACHE_MISSING` | Strict `--offline` mode cannot find the required local threat-intel cache. | Run `vpp intel sync --feed <feed>` on a connected host and transfer the cache, or pass the matching local import flag (for example `--kev-feed`, `--epss-feed`, `--nvd`, `--exploit-db`, `--ghsa`, `--osv`, `--vulncheck-kev`, or `--euvd`). |
| `VPP_OFFLINE_INTEL_CACHE_STALE` | Local threat-intel cache exists in `--offline` mode but is older than the freshness threshold. | Refresh on a connected host (`vpp intel sync --feed <feed>`) and transfer it, or pass a newer local snapshot flag (check `vpp intel status`). |
| `VPP_CONFIG_PRIVILEGED_KEY` | `vpp.toml` contains a privileged or safety-relaxing key (such as `allow_write`, `mcp_scopes`, `host`, `auth_token_env`, `jira`, `jira_*`, or `allow_private*`). | Remove that key from `vpp.toml` and pass it explicitly via CLI or environment variables (or bypass with `--no-config`). |
| `VPP_CONFIG_UNKNOWN_KEY` / `VPP_CONFIG_*` | `vpp.toml` has an unknown key, invalid type/value, path escape, symlink, hardlink, world-writable mode, collision, or exceeds `1 MiB` / depth `64`. | Follow the printed fix, check allowed keys in [Configs](Configs.md), and run `vpp init --check` (or temporarily pass `--no-config`). |
| `VPP_INIT_*` | `vpp init` hit an invalid persona/input/path, existing file without `--force`, type/path collision, or validation error. | Re-run with valid relative non-overlapping paths (or pass `--force` only when overwriting existing starter files intentionally). |
| `VPP_NON_TTY_INTERACTIVE_BLOCKED` | `vpp defer`, `vpp init`, `vpp jira init`, or `vpp jira push` lacked required flags on a non-TTY/CI stdin (or with `--non-interactive`). | Immediate exit code `2` prevents CI hangs. Pass all required flags explicitly (for example `vpp init --non-interactive --persona sysadmin`, `vpp jira init --non-interactive --base-url ... --email ... --project ... --auth-mode env`, `vpp jira push --yes` or `--dry-run`, or full `vpp defer --asset ... --id ... --status ... --rationale ... --owner ...`). |
| `VPP_JIRA_OFFLINE_BLOCKED` | Outbound Jira sync or configuration was attempted while `--offline` mode is active (from CLI or `vpp.toml`). | Re-run without `--offline` (or set `offline = false` in `vpp.toml` / pass `--no-config`) on a networked host. |
| `VPP_JIRA_SSRF_BLOCKED` | Jira base URL or resolved IP was rejected by HTTPS-only, DNS-pinned SSRF egress policy (non-HTTPS, redirects, loopback, cloud IMDS, invalid path/query/fragment, or private IP without opt-in). | Use a public HTTPS Jira URL (`https://<org>.atlassian.net`). For RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) or IPv6 ULA Jira Data Center hosts, explicitly pass `--allow-private-jira` (loopback and cloud IMDS remain blocked). |
| `VPP_JIRA_AUTH_MISSING` | Jira API token was not found for the configured `auth_mode` (`keyring` or `env`). | Install optional keyring support (`pip install "vulnparse-pin[jira]"`) and re-run `vpp jira init`, or export `JIRA_API_TOKEN=<token>` and pass `--auth-mode env`. |
| `VPP_JIRA_CIRCUIT_BREAKER` | Planned Jira issue creations exceeded `max_create` (default `25`, range `1..500`); sync aborted with zero writes. | Review the plan with `vpp jira push --dry-run`, narrow your handoff scope, or explicitly raise the limit with `vpp jira push --max-create <N>`. |
| `VPP_JIRA_NOT_CONFIGURED` | No Jira connection configuration exists yet in the workspace `.vpp.db`. | Run `vpp jira init` (or open **Send to Jira** in `vpp gui --allow-write`) to configure your Jira URL, account email, and default project. |

---

## v2.3.0 Common Issues & Fixes

### 1. DuckDB `.vpp.db` Symlink or Permission (`0o600` / `0o700`) Errors

**Symptoms:**
- `Refusing symlink DuckDB workspace path: ...` or `Refusing symlink DuckDB WAL sidecar: ...`
- `Refusing symlink loop in ...` or `FilePermissionError` / `FilePathError` when opening `.vpp.db`

**Cause:**
- `VppDatabase` (`_validate_duckdb_paths`) checks the `.vpp.db` target, every ancestor directory, and `.wal` / `.tmp` sidecars against symlinks and symlink loops, and enforces `0o600` POSIX permissions on `.vpp.db` / `.wal` files (`0o700` on created directories).

**Fixes:**
- Point `--db` to a real, non-symlinked local path whose parent directories contain no symlinks (for example `/work/vpp.db` instead of a symlinked shortcut).
- If an existing `.vpp.db` or `.vpp.db.wal` has overly permissive modes or belongs to another user, ensure it is owned by the current user with `chmod 600 .vpp.db` (and `chmod 700` on its private state directory).

### 2. Read-Only `$HOME` or `XDG_DATA_HOME` Errors (`--portable`)

**Symptoms:**
- `PermissionError` or path policy errors when running write-capable commands such as `vpp scan`, `vpp demo`, `vpp defer`, `vpp intel sync`, or `vpp ml calibrate`/`train` in containers (`--read-only` rootfs), restricted CI runners, or systemd services where `$HOME` / `~/.local/share` is non-writable.

**Behavior & Fixes:**
- **Read-only subcommands automatically fall back:** `vpp ui`, `vpp export`, `vpp diff`, `vpp simulate`, `vpp verify`, `vpp assets audit`, `vpp jira`, `vpp intel status`, and `vpp ml status` automatically fall back to packaged default configs and stderr logging when `$HOME` or `XDG_DATA_HOME` is read-only (while still failing closed if any existing config file is a symlink or contains corrupt YAML/JSON). `vpp ui` also starts cleanly against read-only `--db` and `--decisions` targets while blocking interactive `f` deferral writes on read-only workspaces.
- **Write-capable commands (`scan`, `demo`, `defer`, `intel sync`, `ml calibrate`/`train`):** Pass `--portable` (`-P`) or set `VULNPARSE_PIN_PORTABLE=1` inside a writable working directory so VulnParse-Pin writes configs, caches, and logs under `./data`.
- Alternatively, mount a writable volume and set `HOME=/work` or `XDG_DATA_HOME=/work/xdg`.
- Note: `vpp verify <runmanifest.json>` is **strictly read-only by default** and does not write to `$HOME` or `XDG_DATA_HOME` unless you explicitly pass a custom `--log-file`.

### 3. `vpp intel status` HMAC, World-Writable, or Checksum Diagnostics

**Symptoms:**
- `vpp intel status` reports `integrity=world-writable`, `integrity=tampered`, `integrity=no-signature`, `integrity=missing-checksum`, `integrity=symlink`, `integrity=unreadable`, `integrity=non-regular`, or `integrity=unexpected-sidecar`.

**Diagnosis:**

```bash
vpp intel status
vpp intel status --json
```

| Reported `health` | Meaning & Fix |
| --- | --- |
| `world-writable` | Cache file or `.sig.json` has group/other-writable (`o+w`) permissions. Fix permissions (`chmod 600 <file>`) or delete and re-sync (`vpp intel sync --refresh`). |
| `unreadable` | Cache file or `.sig.json` has `0o000` (no read bits, enforced even under UID 0). Fix permissions (`chmod 600 <file>`) or delete and re-sync (`vpp intel sync --refresh`). |
| `non-regular` | Cache path, sidecar, or `.sig.json` is a FIFO/socket/directory rather than a regular file. Remove the non-regular target and re-sync (`vpp intel sync --refresh`). |
| `unexpected-sidecar` | An unverified SQLite `-wal`, `-shm`, or `-journal` sidecar exists at rest (including orphan sidecars without a `.sqlite3` file). Remove the unexpected sidecar files and re-sync (`vpp intel sync --refresh`). |
| `tampered` | File digest mismatch, or `VP_SQLITE_HMAC_KEY` / `VP_FEED_CACHE_HMAC_KEY` is set/unset differently from when the cache was created. Export the matching key or re-sync with `vpp intel sync --refresh`. |
| `no-signature` / `missing-checksum` | Sidecar `.sig.json` or `.sha256` is missing. Re-sync (`vpp intel sync --refresh`) or pass `--allow-regen` if local sidecar regeneration is acceptable. |
| `symlink` | Cache file or sidecar is a symlink. Replace with a real file via `vpp intel sync --refresh`. |
| `corrupt` | SQLite index table failed `PRAGMA quick_check` or could not be queried. Remove the corrupt `.sqlite3` file and re-run `vpp intel sync --refresh`. |

> [!NOTE]
> Security hard-fail states (`symlink`, `non-regular`, `world-writable`, `unreadable`, and `unexpected-sidecar`) always fail closed even when `--refresh`, `--refresh-cache`, or `--allow-regen` is passed—clean up or fix the file state before re-syncing.

### 4. Large Scan Rejected (`> 500 MiB` / `--allow-large`)

**Symptoms:**
- `FileInputValidator` or parser rejects a large `.nessus`, `.xml`, `.sarif`, or `.jsonl` file.

**Cause:**
- By default, `FileInputValidator` enforces a `500 MiB` (`max_size_mb=500`) guardrail.

**Fix:**
- Pass `--allow-large` (`-al`) on `vpp scan` to raise the limit up to **`50 GiB`**:

  ```bash
  vpp scan huge_scan.nessus --allow-large --log-level WARNING
  ```

### 5. CSV Export Fails with Exit Code `2` (`--no-csv-sanitize`)

**Symptoms:**
- `[ERROR] Refusing to disable CSV cell sanitization without explicit --confirm-unsafe-csv.` (exit code `2`)

**Cause:**
- Disabling spreadsheet formula-injection protection (`=`, `+`, `-`, `@` prefix neutralization) requires explicit acknowledgment on both `vpp scan` and `vpp export`.

**Fix:**
- Keep default CSV sanitization enabled (recommended), or pass both flags intentionally:

  ```bash
  vpp export --db .vpp.db --format csv --output raw.csv --no-csv-sanitize --confirm-unsafe-csv
  ```

### 6. `vpp diff --fail-on` or `vpp assets audit --fail-on` Exits with Code `2` in CI

**Symptoms:**
- `vpp diff` prints the delta summary and exits with code `2`.
- `vpp assets audit` prints coverage and shadow/stale-rule counts and exits with code `2`.

- **Cause:**
  - Exit code `2` from `vpp diff --fail-on <p1|p2|kev|pre-kev|stale-assumption|handoff-unverified|triage-unverified>` or `vpp assets audit --fail-on <shadow|stale-rules|any>` is an intentional **policy/drift gate trigger** (for example, a deferred CVE entered CISA KEV, crossed EPSS thresholds, triggered a Pre-KEV breakout alert, a remediation handoff failed closed-loop verification, a BOD 26-04 3-day finding lacks verified `CLEAN_NO_IOC_DETECTED` forensic triage, or an unmatched shadow asset / stale `assets.yaml` rule appeared), whereas exit code `1` indicates a runtime, missing-DB, or invalid-run error.

**Fix:**
- Inspect `--output-pr-comment` / `--output-json` (for `vpp diff`) or `--output-md` / `--json` (for `vpp assets audit`) to review invalidated deferrals, Pre-KEV breakouts, or unmatched shadow assets.
- Use `vpp assets bootstrap --db .vpp.db --merge assets.yaml --output assets.yaml` to generate reviewable stubs for shadow assets.
- In CI/cron scripts, branch explicitly on exit code `2` vs `1` (see [Workflow Examples](Workflow%20Examples.md)).

### 7. `vpp verify` Fails on Listed Output Artifacts

**Symptoms:**
- `[FAIL] RunManifest verification failed: ...: Listed output artifact '<key>' is missing: ...`
- `[FAIL] RunManifest verification failed: ...: Output artifact '<key>' digest mismatch: ...`
- `Refusing symlink output artifact '...'`

**Cause:**
- `vpp verify` validates not only `runmanifest.json` and its `ledger_events` SHA-256 chain, but also verifies that every non-null output file recorded under `outputs` exists on disk, is not a symlink (unless `--allow-symlinks-read` is passed), and matches its SHA-256 digest in `output_hashes` (`outputs_sha256`).

**Fixes:**
- Keep exported artifacts (`.json`, `.csv`, `_summary.md`, `_technical.md`, `_dossier.md`/`.html`) at the paths recorded in `runmanifest.json` without post-export editing.
- Do not modify `runmanifest.json` or exported reports after `vpp scan --output-runmanifest` seals them; re-run `vpp scan` or `vpp export` if you need updated outputs.
- If verifying across symlinked artifact directories intentionally, pass `--allow-symlinks-read` (while keeping symlink rejection enabled in untrusted environments).

### 8. `vpp ui` Fails: Missing Textual `[ui]` Dependencies

**Symptoms:**
- `'VppApp' requires optional Textual TUI dependencies (missing: textual). Use 'vpp gui' for the built-in zero-dependency local browser workbench, or install the terminal UI for SSH/headless sessions with: pip install 'vulnparse-pin[ui]'` (exit code `1`)

**Fix:**
- For local desktop work, use **`vpp gui`** right away—it is built into the core install with zero extra packages.
- For interactive terminal triage over SSH or headless sessions, install the optional `[ui]` extra:

  ```bash
  pipx install --force "vulnparse-pin[ui]"
  # or inside your virtualenv:
  pip install 'vulnparse-pin[ui]'
  ```

- For non-interactive `vpp demo` runs without `[ui]`, pass `vpp demo --no-ui` (or `vpp demo --gui` for the built-in browser workbench).

### 9. `dossier.html` Displays `Pending post-export RunManifest seal (see runmanifest.json)`

**Cause:**
- During single-pass `vpp scan` (or `vpp demo`), `dossier.html` and `dossier.md` are written *before* `RunManifest` hashes all output artifacts into `output_hashes` (preventing a circular SHA-256 self-hash).

**Fix:**
- This is expected for inline single-pass exports; `runmanifest.json` holds the authoritative sealed digest and hash of `dossier.html`. If you need the sealed `sha256:...` digest embedded inside `dossier.html` itself (for standalone distribution outside the RunManifest bundle), re-export post-scan from `.vpp.db`:

  ```bash
  vpp export --db .vpp.db --format dossier-html -o out/dossier.html
  ```

### 10. `--enforce-root-read` Rejects Scan Files Under `$PWD`

**Symptoms:**
- `FilePathError: ... is outside allowed roots` when running `vpp scan ... --enforce-root-read` or `vpp verify ... --enforce-root-read` on files in the current working directory.

**Cause:**
- Without `--portable`, `PermFileHandler` anchors `root_dir` to the OS user data directory (`~/.local/share/VulnParse-Pin/`), not `$PWD`.

**Fix:**
- Combine `--enforce-root-read` with `--portable` (`-P`) so `$PWD` becomes `root_dir`:

  ```bash
  vpp scan scans/nessus.xml --portable --enforce-root-read
  vpp verify out/runmanifest.json --portable --enforce-root-read
  ```

### 11. Vendor Export & Webhook Caveats

- **Qualys CSV metadata preambles:** `QualysCSVParser` skips up to 25 non-empty report header lines to locate the real `qid` header row; if a custom export has a longer preamble, trim excess title rows above the `QID` column header.
- **Nmap port-only XML vs. `--nmap`:** Passing `nmap.xml` positionally (`vpp scan nmap.xml`) emits `Informational` open-port findings; pass `--nmap nmap.xml` alongside primary Nessus/Qualys/Trivy/Nuclei scans to enrich exposure and open-port tiebreaking.
- **Signed webhook fails closed:** Setting `--webhook-endpoint` (or `webhook.enabled: true`) without `VP_WEBHOOK_HMAC_KEY` exported fails closed rather than sending unsigned payloads. Export `VP_WEBHOOK_HMAC_KEY` before running `vpp scan`.

### 12. `vpp gui` and `vpp mcp` HTTP `401` / `403` / `409` / `415` / `501` & `--allowed-host` / `--mcp-scopes` Errors

**Symptoms:**
- HTTP client or browser requests to `vpp gui` or `vpp mcp --transport streamable-http` fail with `401`, `403`, `409`, `415`, or `501`, startup refuses a non-loopback or wildcard `--host`, or an MCP tool call is denied by `--mcp-scopes`.

**Causes & Fixes:**
- **Startup refuses non-loopback or wildcard `--host`:** Binding outside loopback (`127.0.0.1`, `::1`, `localhost`) requires `--auth-token-env <ENV_VAR>` pointing to an environment variable at least `16` characters long. Binding to an unspecified wildcard address (`0.0.0.0` or `::`) additionally fails closed unless you pass at least one `--allowed-host <HOST>` entry authorizing the expected hostname(s) or IP(s).
- **`401 Unauthorized`:** Missing or incorrect `Authorization: Bearer <token>` header when `--auth-token-env` is active.
- **`403 Forbidden`:**
  - `Host` header does not match the bound host/port or `--allowed-host` allowlist (DNS-rebinding protection).
  - `Origin` or `Referer` header does not match the bound origin/port or `--allowed-host` allowlist (or `Origin` is missing on mutating `/api/handoff/create` or `/api/assets/promote` browser requests).
  - `Sec-Fetch-Site` header is `cross-site` (or is not `same-origin` / `none` on mutating requests).
  - Missing or mismatched `X-VPP-CSRF` header on mutating `vpp gui` `POST` endpoints.
  - Write-gated operation (`gui_propose_deferral`, `gui_promote_shadow_asset`, or `gui_create_handoff`) invoked without `--allow-write` on `vpp gui`.
- **`409 Conflict` (Optimistic Concurrency Control — `VPP_OCC_CONFLICT`):** Another user, tab, or CI run modified `assets.yaml`/`assets.d/` or `decisions.yaml`/`decisions.d/` after you loaded it, so your `If-Match` header or `expected_*_sha256` digest no longer matches the file(s) on disk. In `vpp gui`, a non-destructive conflict banner preserves your pending edits and offers a **`Reload Latest State`** button to refresh the ETag before resubmitting. On the CLI, inspect the `current_sha256` digest and re-run `vpp defer --expected-sha256 <digest>` (or `--expected-sha256 absent` when creating a new file).
- **`--mcp-scopes` denied errors:** Passing `--mcp-scopes` restricts which MCP tools are exposed (`read,export,handoff,defer,scan,triage`). Any write scope (`export`, `handoff`, `defer`, `scan`, `triage`) fails closed at startup if `--allow-write` is omitted, and invoking a tool outside the active scope set (for example calling `vpp_create_handoff` or `vpp_create_triage_plan` when only `--mcp-scopes read,defer` is active) returns tool-disabled (`-32601`). Add the required scope alongside `--allow-write` only when needed.
- **`415 Unsupported Media Type`:** `POST /api/rpc`, `/api/handoff/create`, `/api/assets/promote` (`vpp gui`), or `POST /mcp` (`vpp mcp`) received a `Content-Type` other than `application/json`.
- **`501 Not Implemented`:** Request included `Transfer-Encoding` (chunked/encoded request bodies are intentionally rejected; send a fixed `Content-Length` instead).

### 13. `vpp assets` Errors (`64 MiB` Cap, `--column-map`, Positional Args)

**Symptoms & Fixes:**
- **`exceeds 67108864 byte limit` (`64 MiB`):** `vpp assets compile` enforces a `64 MiB` hard cap per offline inventory export file. Split oversized exports by region, account, or site before compiling.
- **CSV headers not recognized:** Pass repeatable `--column-map FIELD=HEADER` overrides (for example `--column-map hostname=FQDN --column-map owner=AppTeam`). Each value must follow `FIELD=HEADER` with non-empty left and right sides.
- **`does not accept positional input files` on `audit` / `bootstrap`:** Only `vpp assets compile` accepts positional input files (and requires at least one). For `vpp assets audit` and `vpp assets bootstrap`, pass `--db .vpp.db` (and `--assets assets.yaml` for `audit`) without positional files.

### 14. `vpp simulate` Selector & Validation Errors

**Symptoms & Fixes:**
- **`--target-risk-pct requires --goal risk-pct`:** `--target-risk-pct` is only valid when paired with `--goal risk-pct` (and must be in `(0.0, 100.0]`; omitting it with `--goal risk-pct` defaults to `80.0%`).
- **`--top must be between 1 and 500`:** Pass a positive integer `1..500` to `--top`. (If no selector flags are passed at all, `vpp simulate` defaults to `--top 3` at runtime.)

### 15. GitOps `assets.d/` & `decisions.d/` Duplicate ID or Size-Cap Conflicts

**Symptoms:**
- `Conflicting decision id '...' between decisions fragments` or `Conflicting duplicate decision id '...' found in multiple fragments`
- `Conflicting asset rule id '...' between assets fragments` or `Conflicting defaults key '...' between assets fragments`
- `... exceeds 33554432 byte limit` (`32 MiB`) or `... directory exceeds 67108864 byte aggregate limit` (`64 MiB`)

**Cause & Fixes:**
- Overlay directories reject conflicting duplicate `id` entries, conflicting `defaults` keys across fragments, symlinks/subdirectories, and oversized fragments (`> 32 MiB` per file or `> 64 MiB` total directory) fail-closed instead of guessing a winner.
- Keep each `id` unique across all `.yaml`/`.yml` files in `assets.d/` or `decisions.d/` (and define shared `defaults` in a single fragment), or remove the duplicate fragment file before re-running.

### 16. VEX `not_affected` Statement Did Not Suppress a Finding (`VEX_CONFLICT_OVERRIDE`)

**Symptoms:**
- A finding remains active (`P1` / `P1B` / `P2`) even though `--vex` included a `not_affected` statement, and reports or `ledger_events` show `VEX_CONFLICT_OVERRIDE` or `advisory_incomplete`.

**Cause & Fixes:**
- **Statutory & exploit conflict (`VEX_CONFLICT_OVERRIDE`):** By design, a vendor `not_affected` claim never suppresses a CVE that is active in CISA KEV, triggers `BOD 26-04` statutory `P1` conditions, or has corroborating `active_dast` / verified exploit evidence. The claim is preserved in the audit trail while keeping the finding active for remediation.
- **Incomplete `not_affected` statement (`advisory_incomplete`):** OpenVEX and CycloneDX `not_affected` statements must include both a valid `justification` and an `impact_statement` to suppress non-conflicting findings; otherwise they are recorded as non-suppressing advisories.

### 17. BOD 26-04 3-Day Waiver Invalidated (`forensic_triage_*`) or `--collection-workspace` / `--require-hmac` Errors

**Symptoms & Fixes:**
- **`forensic_triage_missing` / `forensic_triage_unregistered` / `forensic_triage_not_clean` / `forensic_triage_digest_mismatch` / `forensic_triage_scope_mismatch`:** Under `--profile bod-26-04`, `3-day + Forensic Triage` waivers require `forensic_evidence` backed by a verified `CLEAN_NO_IOC_DETECTED` record in DuckDB `triage_runs` for the current `run_id`. Run `vpp triage plan --db .vpp.db`, collect artifacts pre-patch, run `vpp triage pack --db .vpp.db` (and `vpp triage verify --db .vpp.db`), and attach the verified bundle via `vpp defer --triage-manifest <path> --asset-id <asset_id>` or `vpp triage pack --emit-decision-fragment decisions.d/`.
- **`--collection-workspace` / `-WorkspaceDir` / `--workspace-dir` rejected:** Collector workspaces must be absolute, non-symlink/non-reparse paths outside OS system directories (`/`, `/bin`, `/etc`, `/usr`, `\windows`, `\system32`, etc.) with sufficient disk headroom (`--min-free-mb`, default `512`).
- **`--require-hmac` verification failure:** Ensure `VP_TRIAGE_HMAC_KEY` (or the variable named by `--triage-hmac-env`) is exported during both `vpp triage pack` and `vpp triage verify` / `vpp verify` / `vpp defer`.

---

## General Input & Performance Checks

### Input Not Detected or Unsupported

1. Confirm the file is a supported format (`nessus-xml`, `openvas-xml`, `qualys-xml`, `nmap-xml`, `sarif-2.1.0`, `ocsf`, `nuclei-jsonl`, `nessus-csv`, `qualys-csv`).
2. For OCSF `.gz` inputs, ensure the compressed payload is valid JSON/JSONL (`class_uid` `2002` or `2003`) and does not exceed the `512 MiB` default decompression cap (`50 GiB` with `--allow-large`) or `100x` compression ratio guard.
3. Check for truncated XML/SARIF/OCSF exports or unexpected root tags.
4. Use `--show-ingestion-summary` and `--log-level INFO` to inspect parser selection and ingestion confidence. See [Detection and Parsing](Detection%20and%20Parsing.md).

### Slow Processing or Memory Pressure on Large Workloads

1. Pass `--log-level WARNING` or `ERROR` to avoid excessive log I/O on 100k+ findings.
2. Tune DuckDB memory and concurrency explicitly with `VPP_DUCKDB_MEMORY_LIMIT` (for example `4GiB` or `512MB`) and `VPP_DUCKDB_THREADS` (for example `4`, valid range `1..256`) when running in constrained containers or high-core hosts.
3. Keep local intel caches warm via `vpp intel sync` before running `--offline` scans.
4. Validate host memory and throughput expectations against `benchmarks/bench_scale.py` and [Benchmarks](Benchmarks.md).

## Useful Diagnostic Commands

```bash
vpp --version
vpp init --check
vpp config show
vpp scan --debug-path-policy
vpp intel status
vpp demo --no-ui
vpp verify out/runmanifest.json
```

## When Filing an Issue

Include:

1. `vpp --version` output
2. Exact command used (redact sensitive paths, hosts, and tokens)
3. Input format(s) and approximate finding count
4. Relevant `--log-level DEBUG` excerpts and exit code
5. `vpp intel status --json` output (if enrichment-related)

## Related Docs

- [Usage](Usage.md)
- [Installation](Installation.md)
- [Workflow Examples](Workflow%20Examples.md)
- [Remediation Handoff and GitOps Workflows](Remediation%20Handoff%20and%20GitOps%20Workflows.md)
- [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md)
- [Deployment Options](Deployment%20Options.md)
- [RunManifest Overview](RunManifest.md)
- [Upgrade and Migration](Upgrade%20and%20Migration.md)
