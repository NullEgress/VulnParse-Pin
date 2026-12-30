# Remediation Handoff and GitOps Workflows

VulnParse-Pin `v2.2.1` closes the loop between vulnerability prioritization, engineering remediation, and Git-based governance—without requiring a central database server or SaaS backend.

This guide covers three complementary workflows:

1. **Closed-Loop Remediation Handoffs (`RemediationHandoff@1.0`):** Export a tamper-evident patch contract for engineers or coding agents, apply the fixes, and let `vpp diff` mathematically prove that every expected finding closed without regressions.
2. **Zero-Server GitOps Overlays (`assets.d/` and `decisions.d/`):** Manage asset rules and risk waivers as small, reviewable YAML fragments in Pull Requests / Merge Requests, with fail-closed conflict detection and optimistic concurrency protection.
3. **Stateless Jira REST API v3 Handoff (`vpp jira` & `vpp gui`):** Sync prioritized patch groups directly to Jira Cloud or Jira Data Center with deterministic idempotency, owner routing, circuit breakers, and closed-loop verification gates—zero middleware server required.

---

## 1. Closed-Loop Remediation Handoffs (`RemediationHandoff@1.0`)

Traditional vulnerability tools stop once they print a list of CVEs. Teams still have to copy-paste tickets, guess which findings a patch should resolve, and manually check the next scan to see if anything got missed—or broke.

A **`RemediationHandoff@1.0`** contract fixes that gap by packaging:

- **Targeted `Remediation@1.0` Actions:** Ranked package upgrades, container rebuilds, service fixes, or code fixes (`upgrade_package`, `rebuild_image`, `remediate_service`, `fix_code_location`), along with exact CVEs, package PURLs, file paths, and service ports.
- **Sanitized Evidence:** Scanner-supplied titles, summaries, and file paths are stripped of ANSI/control/bidi characters and clearly tagged (`content_trust: untrusted_scanner_fields_sanitized`) with a `sanitization_audit` counter so downstream agents never confuse scanner text with executable instructions.
- **Verification Contract:** The exact list of `expected_closed_finding_ids`, `touched_asset_ids`, and `expected_risk_reduced` used to grade the post-patch scan.
- **Cryptographic Integrity:** Canonical `sha256` payload digest, deterministic `handoff_id` (`hof_v1_<16-hex>`), and optional `hmac-sha256` signature.

### Step 1: Export a Handoff or Agent-PR Bundle (CLI)

Generate a handoff JSON file or a complete `Agent-PR` directory (`handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, and `SHA256SUMS`) from `.vpp.db`:

```bash
# Export an Agent-PR bundle targeting all CISA KEV findings
vpp export --db .vpp.db --format agent-pr-bundle \
  --goal clear-kev \
  --output out/handoff-bundle

# Or select specific actions, top N actions, or a percentage risk cut
vpp export --db .vpp.db --format handoff-json --top 3 -o out/handoff.json
vpp export --db .vpp.db --format handoff-json --action-id act_... --action-id act_... -o out/handoff.json
vpp export --db .vpp.db --format handoff-json --goal risk-pct --target-risk-pct 80 -o out/handoff.json
```

#### Useful Handoff Export Flags (`vpp export`)

| Flag | Purpose |
| --- | --- |
| `--format handoff-json \| agent-pr-bundle` | Write a standalone `handoff.json` or a full 4-file review bundle (`handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, `SHA256SUMS`). |
| `--goal clear-kev \| clear-p1 \| clear-3day \| clear-pre-kev \| risk-pct` | Automatically select the minimal ranked actions needed to achieve a remediation goal. |
| `--target-risk-pct PCT` | Target risk-reduction percentage in `(0, 100]` (required with `--goal risk-pct`). |
| `--top N` | Select the top `N` (`1..500`) ranked remediation actions (defaults to `3` if no selector is specified). |
| `--action-id ACTION_ID` | Select explicit `Remediation@1.0` action IDs (repeatable). |
| `--handoff-hmac-env ENV_VAR` | Sign the handoff with HMAC-SHA256 using the named environment variable (defaults to `VP_HANDOFF_HMAC_KEY` when set). |
| `--webhook-url URL` | Dispatch the signed handoff over pinned-IP HTTPS to a ticketing or automation webhook (blocked when `--offline` is set). |
| `--no-record-handoff` | Skip saving the handoff record and `REMEDIATION_HANDOFF_CREATED` ledger event into `.vpp.db`. |

### Step 2: Verify Closure After Patching (`vpp diff --verify-handoff`)

After engineering applies the patches and runs a follow-up scan into `.vpp.db`, verify the handoff against the new scan run:

```bash
# Ingest post-patch scans into the same workspace
vpp scan scans/wave2/*.sarif --assets assets.d/ --decisions decisions.d/ --db .vpp.db --run-id wave2

# Verify the handoff and fail CI (exit 2) unless every expected finding is closed cleanly
vpp diff --db .vpp.db --base wave1 --target wave2 \
  --verify-handoff out/handoff-bundle/handoff.json \
  --fail-on handoff-unverified
```

*(Note: `--base` and `--target` are convenient option aliases for positional `base` and `target` arguments on `vpp diff`. You can also pass a stored `hof_v1_...` ID directly to `--verify-handoff`, or pass `--handoff-hmac-env` to require a valid HMAC signature during verification. Ready-to-copy CI pipelines wiring this full loop are available in [`examples/ci/github-actions-vpp-closed-loop-gitops.yml`](https://github.com/NullEgress/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml) and [`examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml`](https://github.com/NullEgress/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml).)*

#### Exact Verification Statuses

`vpp diff` first validates baseline binding (`payload["run_id"] == base_run_id`) and non-empty verification contracts (`expected_closed_finding_ids`, `touched_asset_ids`, and `disallow_new_p1_or_kev_on_touched_assets=True`). It then evaluates every finding in `verification_contract.expected_closed_finding_ids` and checks `touched_asset_ids` in the target run, assigning one of **five deterministic statuses** (listed in evaluation precedence order):

| Status | Meaning | `--fail-on handoff-unverified` Exit Code |
| --- | --- | :---: |
| **`REGRESSED_OR_NEW_EXPOSURE`** | One or more new `P1` or CISA KEV findings appeared on a touched asset (takes highest precedence even if all original findings closed). | `2` (Fail) |
| **`UNVERIFIED_ASSET_MISSING`** | One or more `touched_asset_ids` are absent from the target run's `assets` table—preventing empty or host-dropped scans from minting false `VERIFIED_CLOSED` results. `vpp` prints diagnostic code **`VPP_HANDOFF_ASSET_MISSING`**, explaining that a disappeared host does not prove remediation, and advises checking host reachability/scope, re-scanning missing hosts, and running `vpp assets audit --db <db_path>`. | `2` (Fail) |
| **`VERIFIED_CLOSED`** | All touched assets are present in the target run, all expected findings are absent or validly `mitigated`, and `0` new `P1` or CISA KEV exposures appeared. | `0` (Pass) |
| **`PARTIALLY_CLOSED`** | All touched assets are present and some expected findings closed, but one or more targeted findings remain active (with `0` new `P1`/KEV regressions). | `2` (Fail) |
| **`UNRESOLVED`** | All touched assets are present, `0` expected findings were resolved, and `0` new `P1`/KEV regressions occurred. | `2` (Fail) |

### Creating Handoffs via MCP (`vpp_create_handoff`) or Browser GUI

- **MCP (`vpp mcp --allow-write --mcp-scopes read,handoff`):** Agents can call `vpp_create_handoff` (13 total MCP tools: 8 read-only + 5 write-gated) with `goal`, `top_n`, `action_ids`, `output_path`, `bundle_dir`, `hmac_env`, and `record_in_db`, and verify later using the read-only `vpp_diff_and_drift` tool (`verify_handoffs`, `fail_on="handoff-unverified"` or `"triage-unverified"`).
- **Scoped Least Privilege:** Use `--mcp-scopes` (`read,export,handoff,defer,scan,triage`) when launching `vpp mcp --allow-write` so an agent that only needs to create handoffs cannot trigger scans, build triage kits, or modify deferrals.
- **BOD 26-04 3-Day Forensic Triage Integration:** Scope a pre-patch collection kit directly to a handoff (`vpp triage plan --handoff hof_v1_...` or `vpp_create_triage_plan` with `handoff_id`), seal collected evidence (`vpp triage pack --db .vpp.db`), and emit clean-verdict GitOps decision fragments (`--emit-decision-fragment decisions.d/`, refused unless verdict is `CLEAN_NO_IOC_DETECTED`) or attach `--triage-manifest` + `--asset-id` on `vpp defer` so `Triage@2.0` verifies `forensic_evidence` against `triage_runs`. Check 3-day triage coverage in CI with `vpp diff --fail-on triage-unverified`.
- **Browser GUI (`vpp gui`):** Open the **What-If Simulator** or **Exports & Proof** view to use the **Handoff Builder** modal—preview projected impact read-only, download `handoff.json` or `PR_BRIEF.md` in memory, or persist a recorded handoff when launched with `--allow-write`.

> [!NOTE]
> **Remote `vpp gui` / `vpp mcp` Authentication (`--auth-token-env` & `--allowed-host`):** Non-loopback HTTP binds require `--auth-token-env <ENV_VAR>` (pointing to a secret `>= 16` characters). When `--auth-token-env` is active, every HTTP route—including `GET /`, `/healthz`, and `/api/*` (`vpp gui`) as well as MCP `streamable-http` endpoints—strictly enforces `Authorization: Bearer` authentication and returns **`401 Unauthorized`** for missing or invalid tokens. In this mode, `vpp gui` automatically suppresses launching a local browser and prints reverse-proxy / `Authorization: Bearer` connection instructions; **never embed secrets in URLs**. Use repeatable `--allowed-host <HOST>` to explicitly allowlist `Host`/`Origin` headers (required for unspecified wildcard binds such as `0.0.0.0` or `::`, while wildcard literals remain rejected from host headers).

---

## 2. Zero-Server GitOps Overlays (`assets.d/` & `decisions.d/`)

Single monolithic `assets.yaml` and `decisions.yaml` files create Git merge conflicts when multiple teams propose asset tags or CVE deferrals at the same time. In `v2.2.1`, every `--assets` and `--decisions` flag across `vpp scan`, `vpp diff`, `vpp ui`, `vpp gui`, `vpp export`, `vpp assets`, and `vpp mcp` accepts **either a single file or a directory** (`assets.d/` / `decisions.d/`). Workspace-scoped GUI dismissals and snoozes stored in `gui_decisions` (upcoming `v2.3`) also auto-merge with `decisions.d/` and `--vex` during triage, diff, and Drop & Diff evaluation.

### How Overlay Directories Work

```text
security-policy/
├── assets.d/
│   ├── 00-defaults.yaml
│   ├── 10-edge-gateway.yaml
│   └── 20-payments-prod.yaml
└── decisions.d/
    ├── dec-cve-2023-38545-internal-app-9a4c11e2.yaml
    └── dec-cve-2024-90001-staging-db-31f08b14.yaml
```

1. **Deterministic Lexicographic Loading:** Immediate `*.yaml` and `*.yml` files inside the directory are discovered and merged in strict lexicographic filename order (`00-...`, `10-...`, `20-...`). Dotfiles (such as `.vpp.lock` or `.gitkeep`) are ignored, and subdirectories are not traversed.
2. **Fail-Closed Conflict Detection:** If two fragments define the same `id` (or conflicting `defaults` keys in `assets.d/`) with different content, `vpp` immediately aborts instead of silently picking one winner. Identical duplicate entries are deduplicated cleanly.
3. **Symlink & Size Safety:** Any symlinked directory, symlinked fragment, non-regular file (FIFO/device/socket), fragment over `32 MiB`, or directory over `64 MiB` is rejected fail-closed.
4. **Single-Pass Aggregate SHA-256:** Each fragment is read once into memory for both YAML parsing and hashing, producing a deterministic aggregate SHA-256 recorded in DuckDB (`runs.assets_sha256`, `runs.decisions_sha256`) and `RunManifest`.

### Bootstrapping a GitOps Workspace (`vpp init`)

Before creating fragments by hand, bootstrap `vpp.toml` plus starter `assets.d/` and `decisions.d/` overlay directories in your repository root:

```bash
# Interactive wizard (or pass --non-interactive --persona devsecops)
vpp init

# Read-only validation of vpp.toml and referenced overlay paths (including symlink/sidecar checks)
vpp init --check
```

`vpp.toml` uses a closed allowlist of safe workspace defaults (`version`, `db`, `assets`, `decisions`, `vex`, `profile`, `ml_mode`, `offline`, `intel_cache_dir`, `output_dir`, `default_export_format`, `gui_port`) and rejects privileged or safety-relaxing keys (`VPP_CONFIG_PRIVILEGED_KEY`) as well as unknown keys (`VPP_CONFIG_UNKNOWN_KEY`) fail-closed. Inspect active settings and where each value came from with `vpp config show`, or bypass workspace config loading on any command with `--no-config`.

### Generating Reviewable PR Fragments (`vpp defer`, MCP & GUI)

On an interactive terminal, running `vpp defer` without all required flags (`--asset`, `--id`, `--status`, `--owner`, `--rationale`) launches the **guided interactive deferral wizard**:

- **Option 1 (default unless `--db` or `--expected-sha256` was passed):** Emits a standalone GitOps fragment (`decisions.d/<id>.yaml`) with **zero DuckDB mutation**, ideal for PR/MR review.
- **Option 2:** Upserts into your configured `--decisions` target (`decisions.yaml` by default) with automatic optimistic concurrency SHA-256 checking (using `absent` if the file does not yet exist).
- Before writing, the wizard displays a full **Decision Preview** and asks `Write decision? [y/N]: `. After saving, it prints an exact, shell-quoted **`Reproducible CLI command:`** (`vpp defer --non-interactive ...`) ready to paste into PR descriptions or audit logs.

In CI or non-TTY scripts (or whenever `--non-interactive` is passed), missing required flags fail closed immediately with exit code **`2`** (`VPP_NON_TTY_INTERACTIVE_BLOCKED`) instead of hanging on prompts.

To emit a standalone, schema-validated fragment non-interactively without editing `.vpp.db` or overwriting a shared `decisions.yaml`:

```bash
# Write <decision_id>.yaml directly into decisions.d/ without touching DuckDB
vpp defer \
  --asset "internal-app-*" \
  --id CVE-2023-38545 \
  --status deferred \
  --rationale "Mitigated by internal reverse proxy; upgrade scheduled in Sprint 42" \
  --owner "platform-sec" \
  --expires 2027-06-01 \
  --in-kev false \
  --max-epss 0.25 \
  --fragment-dir decisions.d/

# Or write to a specific fragment file path
vpp defer ... --output-fragment pr-waivers/curl-deferral.yaml
```

- **MCP (`vpp_propose_deferral`):** Pass `fragment_dir="decisions.d"` or `output_fragment="..."` to emit a validated YAML fragment (`db_mutated: false`) ready for a Git branch / PR without mutating `.vpp.db`.
- **Browser GUI (`vpp gui`):** Even in **default read-only mode** (without `--allow-write`), clicking **Copy GitOps Fragment YAML** invokes the read-only `gui_render_decision_fragment` endpoint, validating all predicates and rendering clean `decisions.d/<id>.yaml` YAML in memory with zero disk or database writes.
- **Dismiss / Snooze Drawer (Overlay #1, upcoming `v2.3`):** With `--allow-write`, analysts can dismiss CVE/GHSA findings with OpenVEX `not_affected` justifications (`mode: vex_dismiss`) or apply a `1..365`-day snooze (`mode: snooze`, default `30` days, `accepted`/`deferred`) directly into the workspace-scoped `gui_decisions` table (`POST /api/workflows/dismiss`), logging a hash-chained `GUI_DECISION_RECORDED` ledger event. Dismissals auto-merge with `--vex` statements via canonical `load_vex_registry_from_db()` so fail-closed `VEX_CONFLICT_OVERRIDE` protections remain intact whenever active exploitation or statutory P1 evidence contradicts a suppression claim. Click **Export GitOps YAML** or **Export OpenVEX JSON** (`GET /api/workflows/decisions/export?format=yaml|openvex`, read-only with `X-VPP-CSRF` and `Sec-Fetch-Site` checks) to download `vpp_gui_decisions.yaml` or OpenVEX v0.2.0 `vpp_gui_decisions.openvex.json` ready for a Git pull request.
- **Shadow-IT Quick-Tag (`vpp gui --allow-write`):** Promote unmatched Shadow IT hosts straight from the **Assets & Shadow IT** tab into `assets.yaml` or `assets.d/`, logging a hash-chained `GUI_ASSET_RULE_PROMOTED` ledger event.

### Optimistic Concurrency Control (`--expected-sha256` / `409 Conflict`)

When teams or agents update shared `decisions.yaml` / `decisions.d/` or `assets.yaml` / `assets.d/` targets directly, VulnParse-Pin protects against silent lost updates:

- **Directory File Lock (`.vpp.lock`):** Directory mutations acquire an advisory lock on `.vpp.lock` inside the overlay directory and perform atomic write + DuckDB rollback if any step fails.
- **CLI (`vpp defer --expected-sha256 <digest>`):** Verifies the current on-disk `decisions` SHA-256 before writing; if another user modified the policy first, `vpp defer` aborts with **`VPP_OCC_CONFLICT`** without overwriting their changes. Pass **`--expected-sha256 absent`** as a create-only guard when you want `vpp defer` to fail if the target `decisions.yaml` already exists.
- **MCP (`vpp_propose_deferral`):** Accepts `expected_decisions_sha256` / `expected_sha256` and rejects stale writes fail-closed (`VPP_OCC_CONFLICT`) when the on-disk decisions digest has changed.
- **GUI (`vpp gui`):** Supports `expected_decisions_sha256` / `expected_assets_sha256` / `expected_sha256` and HTTP `ETag` / `If-Match` headers, returning **HTTP `409 Conflict`** (`VPP_OCC_CONFLICT`) with an **`OCC ETag`** banner showing expected vs. current on-disk digests. Your pending browser edits are preserved—click **`Reload Latest State`** to refresh cleanly before submitting again.

---

## 3. Stateless Jira REST API v3 Handoff (`vpp jira` & `vpp gui`)

Teams that track remediation in Jira Cloud or Jira Data Center can sync prioritized `RemediationHandoff@1.0` patch groups directly from `.vpp.db`—without running a webhook broker, SaaS relay, or middleware database.

- **Zero Secrets at Rest:** API tokens are never saved in `.vpp.db`, `vpp.toml`, or sync receipts. Install the optional keyring extra (`pip install "vulnparse-pin[jira]"`, `keyring>=25.0.0`, MIT) for OS Keychain / Secret Service storage, or export `JIRA_API_TOKEN` at runtime with `--auth-mode env`.
- **Hardened Egress (`http_egress.py`):** All requests enforce HTTPS-only, DNS-pinned sockets, redirect blocking, bounded reads, and strict SSRF protection. Use `VPP_JIRA_CA_BUNDLE` for private enterprise CA bundles and pass `--allow-private-jira` explicitly for RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) or IPv6 ULA Jira Data Center hosts (loopback, cloud IMDS, and non-HTTPS URLs remain unconditionally blocked). `vpp.toml` rejects `jira`, `jira_*`, and `allow_private*` keys fail-closed (`VPP_CONFIG_PRIVILEGED_KEY`).

### 3-Phase Lock-Free Sync & Idempotency

Every `vpp jira push` and GUI push executes in three clean phases so DuckDB write locks are never held across network I/O:

1. **Phase 1 (Read-Only Snapshot):** Reads `.vpp.db` configuration, handoff actions, routing rules (overlaying `--assets` / `assets.d/` rules in memory), and optional `--verify-diff` context, then closes the database handle.
2. **Phase 2 (Stateless Planning, Safety Gates & HTTP Sync):** Evaluates each patch-group partition against live Jira REST API v3 issues matched by the `vpp-managed` label and deterministic `vpp-id:<12-hex>` SHA-256 key (`project_key|remediation_action_key`), assigning one of five actions:
   - **`CREATE`:** No managed issue exists yet for this `(project_key, remediation_action_key)` pair.
   - **`UPDATE`:** Managed issue exists and its `vpp.handoff` entity property `payload_hash` (16-hex SHA-256 over sorted assets, CVEs, SSVC decision, and fix action) changed—updates issue and posts a delta comment.
   - **`REOPEN`:** Issue is in a `Done` state, but follow-up verification shows findings remain active (disabled with `--no-reopen`).
   - **`CLOSE`:** Follow-up verification confirms all scoped findings closed cleanly (disabled with `--no-auto-close`).
   - **`NOOP`:** Managed issue already matches the current `payload_hash` with no transition needed.
   If planned `CREATE` operations exceed the `max_create` circuit breaker (default **`25`**, allowed range **`1..500`**), sync aborts immediately with `VPP_JIRA_CIRCUIT_BREAKER` and **`0`** Jira writes. Non-TTY CI runs require `--yes` (or `--dry-run`) when any mutations are planned.
3. **Phase 3 (Short Commit & Audit Receipt):** Opens a brief read-write `.vpp.db` handle to save synced `assets_d` rules, optional `gui_memory` owner overrides (only for succeeded sync pairs), cached Jira `accountId` values, `jira_sync_receipts`, and a hash-chained **`JIRA_HANDOFF_SYNCED`** ledger event. Pass `--receipt-out <path>` to write an auditable `0o600` POSIX SHA-256 receipt JSON file (symlinks and hardlinks are refused).

### Closed-Loop Verification & Auto-Close Blocks

Produce a verification diff JSON using `vpp diff --verify-handoff <ID_OR_PATH> --output-json out/verify_diff.json` and pass it to `vpp jira push --verify-diff out/verify_diff.json`. Auto-close is **fail-closed** and automatically blocked in all of these conditions:

- **`UNVERIFIED_ASSET_MISSING`:** One or more touched assets disappeared from the follow-up scan.
- **Unverified BOD 26-04 3-Day Forensic Triage:** Any 3-day tier finding in scope lacks a **`CLEAN_NO_IOC_DETECTED`** attestation.
- **`REGRESSED_OR_NEW_EXPOSURE`:** New high-risk or escalated exposure appeared on a touched asset.
- **`PARTIALLY_CLOSED` / `UNRESOLVED`:** One or more targeted findings remain active (keeps tickets open, or reopens `Done` tickets unless `--no-reopen` is set).

### `owners.csv` Schema & Export

Import spreadsheet-friendly owner mappings with `vpp jira owners import owners.csv` (`10 MiB` max, pinned `dir_fd` + `O_NOFOLLOW` non-symlink read). Comments starting with `#` and blank lines are skipped:

| Column | Required | Format & Notes |
| --- | :---: | --- |
| `target` | Yes | Auto-classified as `tag:<value>`, wildcard (`*`), IPv4/IPv6 CIDR, repository/image path (contains `/`), or hostname/glob. |
| `jira_project` | Yes | Uppercase Jira project key (1–16 chars starting with `A-Z`, e.g., `PAY`, `SEC_OPS`). |
| `owner_email` | Yes | Valid ASCII email address resolved to a Jira `accountId` at sync time. |
| `components` | No | Semicolon-delimited (`;`) Jira component names (e.g., `checkout;api`). |
| `labels` | No | Semicolon-delimited (`;`) Jira labels (e.g., `prod;tier-1`). |
| `issue_type` | No | Jira issue type override (defaults to workspace `default_issue_type`, typically `Task`). |

```csv
target,jira_project,owner_email,components,labels,issue_type
payments-api-01.internal,PAY,payments-oncall@example.org,checkout;api,prod;tier-1,Bug
ghcr.io/acme/web-*,WEB,web-team@example.org,frontend,container,Task
tag:dmz,NET,netsec@example.org,edge,external,Task
```

Export unified routing rules anytime with `vpp jira owners export --format csv` (formula-injection sanitized) or `--format yaml` (`assets.d/`-compatible YAML with `tags.jira_project`, `tags.jira_components`, `tags.jira_labels`, and `tags.jira_issue_type`).

### 4-Tier Routing Precedence & Multi-Project Splitting

When evaluating rules for each affected asset, VulnParse-Pin ranks **match specificity first**, then **4-tier source precedence**, then ascending `rule_id`:

1. **Specificity:** Exact `host` / `repo` (**`300`**) > glob `host` / `repo` (**`250`**) > `cidr` / `tag` (**`200`**) > `wildcard` (**`100`**).
2. **4-Tier Source Tie-Breaker:** **`gui_memory`** > **`assets_d`** > **`owners_csv`** > **`default_project`** (`jira_config.default_project`).

Rules in `assets.d/` opt into Jira routing using `tags.jira_project` (or `tags.jira_project_key`), optional `tags.jira_owner_email` (falling back to rule `owner`), `tags.jira_issue_type`, `;`-delimited `tags.jira_components`, and `tags.jira_labels`. `env` tags act as global `tag` matchers only when a rule has no host, repo, or CIDR selectors.

When a single remediation patch group spans assets routed to different Jira projects (for example `PAY` and `WEB`), `vpp jira` deterministically **splits the patch group** into one managed issue per destination project—each with its own `vpp-id:<12-hex>` key, filtered asset list, and assigned owner.

### Browser GUI **Send to Jira** Modal & Workflow Overlays (`vpp gui`)

Launch `vpp gui --db .vpp.db --assets assets.d/ --allow-write` to manage Jira handoffs and daily triage workflows visually (served via `/assets/vpp-jira.js`, `/assets/vpp-workflows.js`, `/api/jira/*`, and `/api/workflows/*`):

- Patch groups show live clickable ticket status badges backed by `GET /api/jira/status` (5-minute metadata cache; zero outbound HTTP when unconfigured or `--offline`).
- Select one or more patch groups and click **Send to Jira** to preview exact `CREATE`/`UPDATE`/`REOPEN`/`CLOSE`/`NOOP` counts (read-only via `POST /api/jira/preview`), override destination project/owner, toggle **Remember owner assignments for future scans** (saved as `gui_memory`), or click **Import owners.csv**.
- Saving config (`POST /api/jira/config`), importing CSV rules (`POST /api/jira/owners/import`), and pushing tickets (`POST /api/jira/push`) all require `--allow-write`. Pass `--offline` to enforce strict zero-egress or `--allow-private-jira` for private HTTPS Jira Data Center endpoints.

Beyond the **Dismiss / Snooze Drawer** (Overlay #1 above), five additional workflow overlays (upcoming `v2.3`) streamline daily remediation without adding external servers or JavaScript CDNs:

- **Drag-and-Drop "Drop & Diff" (Overlay #2):** Drop follow-up scan files directly into the browser (`POST /api/workflows/drop-ingest`, `--allow-write`) to ingest them strictly offline against local threat-intel caches and immediately see what changed against the prior baseline. Uploads are bounded to `10` files, `50 MiB` per file, `100 MiB` total (`256 KiB` multipart overhead cap, `16` metadata parts max), `6` allowed extensions (`.csv`, `.json`, `.jsonl`, `.nessus`, `.sarif`, `.xml`), and a `60s` upload deadline.
- **Sticky Sprint Budget Simulator Bar (Overlay #3):** As you check or uncheck remediation patch groups, a pinned bar totals **Sprint Patches**, **KEVs Eliminated**, **Findings Collapsed**, and **Risk Reduction**—then launches the Jira handoff modal in one click via **Send Selected Sprint to Jira**.
- **Unassigned Assets Pill & Bulk-Assign Modal (Overlay #4):** A header pill (`<N> Unassigned Hosts` / `All Hosts Assigned`, backed by read-only `GET /api/workflows/unassigned-assets`) groups hosts lacking owner routes by subnet, prefix, or direct match. Submit bulk assignments (`POST /api/workflows/bulk-assign-owners`, `--allow-write`) to persist reusable `gui_memory` routing rules across future scans.
- **Zombie-Ticket Reconciliation Banner (Overlay #5):** Flags Jira issues marked `Done` whose findings remain active in the latest scan (read-only `GET /api/jira/zombies` with a 60-second cache). Clicking **Reopen Tickets with Scan Evidence** (`POST /api/jira/reopen`, `--allow-write`) executes a strictly `REOPEN`-only sync plan (`0` creates, updates, or closes—never tripping the `max_create` circuit breaker) and attaches scan-evidence comments.
- **Auditor & Exec Packet (Overlay #6):** Click **Auditor & Exec Packet (HTML)** (or run `vpp export --format audit-packet`) to generate a standalone, print-ready offline HTML5 packet (`audit_packet_<run_id>.html`) summarizing executive posture, SLA buckets, active/overridden waivers, Jira receipts, and ledger integrity under a zero-script `<meta>` CSP (`default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; object-src 'none'`).

---

## Related Documentation

- [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md)
- [ADR-0005: Remediation Handoff (`RemediationHandoff@1.0`) & Zero-Server GitOps Seam](adr/ADR-0005-remediation-handoff-and-gitops.md)
- [GitHub Actions Closed-Loop GitOps CI Template](https://github.com/NullEgress/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml)
- [GitLab CI Closed-Loop GitOps CI Template](https://github.com/NullEgress/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml)
- [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md)
- [Workflow Examples](Workflow%20Examples.md)
- [Configs Reference](Configs.md)
- [Security Features](Security%20Features.md)
