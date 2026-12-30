# Configs

This page is the technical reference for VulnParse-Pin v2.2.1 configuration files, workspace context YAML (`assets.yaml`/`assets.d/` and `decisions.yaml`/`decisions.d/`), environment variables, and CLI policy overrides.

## Configuration Surfaces

VulnParse-Pin separates **engine policy** (user/system defaults), **workspace operational defaults** (`vpp.toml`), and **engagement context** (per-workspace inventory & triage decisions):

1. **Engine policy files** (`src/vulnparse_pin/resources/` provisioned into `paths.config_dir`):
   - `config.yaml` (`version: v2`) — runtime profile, `signal_reliability`, `triage`, `feed_cache`, `enrichment`, `nmap_ctx`, `summary`, `webhook`, `ml`
   - `scoring.json` (`version: v2`) — EPSS v5 breakpoints, Track A/B evidence points, risk bands, multi-CVE decay
   - `tn_triage.json` (`meta.version: "1"`) — `topn` decay/limits, `inference` predicates, and `aci` token rules
2. **Workspace operational defaults** (`vpp.toml`, generated/checked via `vpp init` and inspected via `vpp config show`):
   - Zero-dependency Python 3.11+ `tomllib` config storing strictly non-privileged, workspace-contained project defaults (`version = 1`).
3. **Workspace context configs** (supplied via `--assets` and `--decisions` as single YAML files or GitOps overlay directories):
   - `assets.yaml` or `assets.d/` (`src/vulnparse_pin/core/schemas/assets.schema.json`) — inventory matching rules (`aliases`, `cidrs`, `hostnames`, `uris`, `images`, `repos`), `criticality`, `internet_facing`, `owner`, `env`, `tags`, and optional inline `decisions`
   - `decisions.yaml` or `decisions.d/` (`src/vulnparse_pin/core/schemas/decisions.schema.json`) — audit-defensible `deferred`, `accepted`, and `mitigated` entries with expiration and assumption predicates (`vpp defer`)
4. **Runtime controls:** CLI flags (`src/vulnparse_pin/cli/args.py`) and integrity/token environment variables.

> [!NOTE]
> `ConfigValidator` accepts legacy `version: v1` `config.yaml` and `scoring.json` files and auto-projects them to `v2` defaults with a warning.

## Config Location and Mode Behavior (`AppPaths`)

Path layout is resolved by `AppPaths.resolve()` (`src/vulnparse_pin/core/apppaths.py`):

- **System mode (default):** OS-native app data directory via `platformdirs.user_data_dir("VulnParse-Pin")`.
- **Portable mode (`--portable` / `-P` or `VULNPARSE_PIN_PORTABLE=1`):** Project-local `./data/` tree for config, cache, logs, and outputs.

## `vpp.toml` Workspace Configuration (`version = 1`)

Implemented in `src/vulnparse_pin/core/workspace_config.py` using Python 3.11+ stdlib `tomllib` (zero new runtime dependencies). Use `vpp init` to scaffold a workspace `vpp.toml` and starter overlays, `vpp init --check` to validate read-only, and `vpp config show [--json]` to inspect effective values and per-setting provenance.

### Discovery, Flags & Precedence

- **Discovery:** Starting from the current working directory, `discover_workspace_config()` walks upward up to `MAX_DISCOVERY_DEPTH = 64` directories looking for `vpp.toml`, stopping immediately after checking any directory containing `.git` (preventing traversal into parent directories above a repository root) or reaching the filesystem root.
- **Override flags:** Pass `--config <PATH>` (before or after the subcommand) to load an explicit `vpp.toml`, or `--no-config` to disable discovery entirely. Combining `--config` and `--no-config` fails closed (`VPP_CONFIG_CONFLICT`, exit `2`).
- **Precedence (`CLI > vpp.toml > default`):**

| Priority | Source | Notes |
| --- | --- | --- |
| `1` *(highest)* | Explicit CLI flag | Overrides `vpp.toml` and built-in defaults (including `--no-offline` overriding `offline = true`) |
| `2` | `vpp.toml` | Applied only to matching subcommands and non-privileged operational keys |
| `3` *(lowest)* | Built-in default | Used when neither CLI flag nor `vpp.toml` sets the key |

### Allowed Keys (Closed 12-Key Allowlist)

Unknown top-level keys or tables fail closed with `VPP_CONFIG_UNKNOWN_KEY`.

| Key | Type / Allowed Values | Applied To / Behavior |
| --- | --- | --- |
| `version` | Integer `1` (strict; booleans rejected) | Schema version (defaults to `1` if omitted) |
| `db` | Relative file path | `scan`, `diff`, `export`, `ui`, `gui`, `ml`, `mcp`, `assets`, `simulate`, `jira` (upcoming `v2.3`), `triage plan`; conditional on `triage pack` (only when `--plan` is a `trg_v1_<16hex>` ID and DB exists) and `defer` (skipped for fragment exports or missing DB) |
| `assets` | Relative file or `assets.d/` path | `scan`, `diff`, `ui`, `gui`, `export`, `mcp`, `assets`, `jira` (upcoming `v2.3`) |
| `decisions` | Relative file or `decisions.d/` path | `scan`, `diff`, `ui`, `gui`, `export`, `mcp`; `defer` (skipped when `--output-fragment` or `--fragment-dir` is set) |
| `vex` | Relative path list (up to `MAX_VEX_ENTRIES = 64`) | `scan` |
| `profile` | `"default"` \| `"bod-26-04"` | `scan`, `diff` |
| `ml_mode` | `"off"` \| `"shadow"` \| `"active"` | `scan`, `triage plan` |
| `offline` | Boolean (`true` \| `false`) | `scan`, `diff`, `export`, `intel`, `gui`, `jira` (upcoming `v2.3`; overridden by `--offline` / `--no-offline`) |
| `intel_cache_dir` | Relative directory path | Cache directory override forwarded to `AppPaths.resolve()` when supported (e.g., `intel status`) |
| `output_dir` | Relative directory path | `ui` default export dir; `export` writes `<output_dir>/<canonical_filename>` when `-o` is omitted (`-o -` forces stdout for text/HTML/JSON-text formats); `triage plan` nests `<output_dir>/vpp_triage_plan_<safe_run_id>` and `triage pack` nests `<output_dir>/vpp_triage_evidence_<safe_triage_id>` when `--output-dir` is omitted |
| `default_export_format` | One of 12 `vpp export --format` choices (including `"audit-packet"`) | `export` when `--format` is omitted |
| `gui_port` | Integer `0..65535` (booleans rejected) | `gui` when `--port` is omitted and bind host is loopback |

### Rejected Privileged Keys (`VPP_CONFIG_PRIVILEGED_KEY`)

`_scan_forbidden_keys_recursive()` rejects privileged or safety-relaxing keys anywhere in `vpp.toml` (top-level or nested tables): `allow_write`, `mcp_scopes`, `allow_large`, `trusted_proxy_cidrs`, `host`, `gui_host`, `mcp_host`, `bind_host`, `allowed_hosts`, `allowed_host`, `auth_token`, `auth_token_env`, `vulncheck_token_env`, `bearer_token`, `api_key`, `webhook_url`, `webhook_endpoint`, `webhook_secret`, `webhook_signing_key`, `webhook_hmac_key`, `handoff_hmac_env`, `triage_hmac_env`, `require_hmac`, `no_csv_sanitize`, `confirm_unsafe_csv`, `allow_symlinks_read`, `forbid_symlinks_read`, `forbid_symlinks_write`, `enforce_root_read`, `enforce_root_write`, `file_mode`, `dir_mode`, `portable`, `allow_degraded_input`, `allow_regen`, `vex_override`, `skip_vex_conflict`, `disable_vex_override`, `parser_override`, `disable_xxe`, `allow_dtd`, `allow_entities`, plus `jira`, any `jira_*` key (including `jira_url`, `jira_base_url`, `jira_endpoint`, `jira_email`, `jira_email_env`, `jira_token`, `jira_token_env`, `jira_api_token`, `jira_api_token_env`, `jira_pat`, `jira_pat_env`, `jira_password`, `jira_secret`, `jira_auth_mode`, `jira_allow_private`, `jira_max_create`, `jira_ca_bundle`), and any `allow_private*` key (`allow_private_jira`, `webhook_allow_private`, `allow_private`). Pass these explicitly via CLI flags, `vpp jira init`, or environment variables.

### Hardening & Validation Guards

- **File & directory integrity:** Opened via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` parent pinning; enforces `st_nlink == 1` (rejects hardlinks), rejects symlinks/loops, non-regular files, and POSIX world-writable (`S_IWOTH`) files or parents, checks TOCTOU stability, and caps size at `MAX_WORKSPACE_CONFIG_BYTES = 1 MiB` and TOML nesting depth at `MAX_TOML_SCAN_DEPTH = 64`.
- **Containment:** All path values must be clean relative paths inside the workspace root—rejecting `~`, absolute/drive-qualified paths (`C:foo`), `..` traversal, `.`, VCS metadata (`.git`, `.hg`, `.svn`), `.toml` path segments, and control/BiDi/NUL characters (`VPP_CONFIG_PATH_ESCAPE`, `VPP_CONFIG_INVALID_PATH`).
- **Pairwise collision checks:** Rejects exact or ancestor/descendant overlaps across `vpp.toml`, `db`, `db.wal`, `db.tmp`, `assets`, `decisions`, `output_dir`, `intel_cache_dir`, and `vex[]` (`VPP_CONFIG_PATH_COLLISION`).
- **Protected-target write checks:** `assert_workspace_output_target_not_protected()` prevents export, fragment, and triage outputs from overwriting or overlapping `vpp.toml`, `--config`, `.vpp.db` (+ `.wal`/`.tmp`), assets, decisions, VEX inputs, `intel_cache_dir`, or engine configs.

### `vpp init` Personas & `vpp config show`

`vpp init` supports four persona presets (`sysadmin`, `msp`, `devsecops`, `fceb`)—all defaulting to `assets.d/`, `decisions.d/`, `ml_mode = "shadow"`, `offline = false`, `output_dir = "reports"`, and `gui_port = 8787`:

| Persona | `profile` | `default_export_format` |
| --- | --- | --- |
| `sysadmin` | `"default"` | `"dossier-html"` |
| `msp` | `"default"` | `"roadmap-html"` |
| `devsecops` | `"default"` | `"remediation-md"` |
| `fceb` | `"bod-26-04"` | `"dossier-html"` |

Validate any workspace configuration read-only with `vpp init --check` (checks `vpp.toml`, DuckDB/sidecar symlink safety, and existing `assets`/`decisions` paths) and inspect effective settings + provenance with `vpp config show [--json]`.

## `config.yaml` Reference (`version: v2`)

### Top-level & Triage Policy

- `version`: `"v2"` (or legacy `"v1"` auto-projected)
- `profile`: `"default"` or `"bod-26-04"`
- `signal_reliability` (4-layer precedence from highest to lowest: `config.yaml` root `signal_reliability` > `config.yaml` `enrichment.signal_reliability` > `scoring.json` `signal_reliability` > built-in defaults):
  - `enabled`: `true`
  - `weights`: `active_dast: 1.0`, `credentialed_host: 1.0`, `sca_container: 0.90`, `uncredentialed_banner: 0.85`, `cloud_cspm: 0.85`, `static_sast: 0.55`, `network_probe: 0.80` (each weight validated in `[0.0, 2.0]`)
- `triage`:
  - `default_profile`: `"default"` (or `"bod_26_04"`)
  - `static_sast_p1_cap`: `true` (prevents uncorroborated SAST findings from triggering `P1`)

### Feed TTL & NVD / OSV Controls

- `feed_cache.defaults.ttl_hours` (`24`) and per-feed `feed_cache.ttl_hours.{exploit_db,kev,epss,nvd_yearly,nvd_modified,osv,ghsa}` (integer TTL hours constrained by `config.schema.json` to `1–8760`).
- `feed_cache.feeds.nvd`: `enabled`, `start_year` (`2002`), `end_year` (`null`), `ttl_yearly`, `ttl_modified`, `sqlite_enforce_permissions` (`true`), `sqlite_file_mode` (`"0o600"`), `sqlite_max_age_hours` (`336`), `sqlite_max_rows` (`500000`).
- `feed_cache.feeds.osv`: `enabled`, `ttl_hours` (`24`).

### Enrichment & Confidence (`enrichment`)

- `ghsa_source`: `null` | `"online"` | `"offline"` (CLI `--ghsa` overrides; config alone does not auto-enable online lookups)
- `ghsa_online_prefetch_budget`: `25` (overridden by `--ghsa-budget`)
- `ghsa_token_env`: `"VP_GHSA_TK"` (falls back to `GITHUB_TOKEN`; validated env name and GitHub token prefix)
- `ghsa_cache`: `sqlite_max_age_hours: 336`, `sqlite_max_rows: 500000`
- `osv_source`: `null` (overridden by `--osv <PATH>`)
- `signal_reliability`: optional `{enabled, weights}` fallback block accepted by `config.schema.json` (overridden by root `signal_reliability` in `config.yaml`, and taking precedence over `scoring.json` `signal_reliability`)
- `confidence`:
  - `model_version`: `"v2"`
  - `max_score`: `100`, `base_scanner`: `35`
  - `weights`: `nvd: 25`, `kev: 15`, `epss: 10`, `exploitdb: 10`, `ghsa: 15`, `osv: 15`
  - `ghsa_signals`: `advisory_confidence_bonus: 3`, `max_advisory_confidence_bonus: 9`, `exploit_signal_on_high_severity: false`, `exploit_signal_confidence_bonus: 5`

### Nmap Context (`nmap_ctx`) & Summary (`summary`)

- `nmap_ctx.port_tiebreak_enabled`: `true`
- `nmap_ctx.scoring_port_bonus`: `0.0` (schema-bounded `0.0–5.0`)
- `summary.top_n_findings`: `20`

### Signed Webhooks (`webhook`)

- `enabled`, `signing_key_env` (`"VP_WEBHOOK_HMAC_KEY"`), `key_id` (`"primary"`), `timeout_seconds` (`5`), `connect_timeout_seconds` (`3`), `read_timeout_seconds` (`5`), `max_retries` (`2`), `max_payload_bytes` (`262144`), `replay_window_seconds` (`300`), `allow_spool` (`true`), `spool_subdir` (`"webhook_spool"`), `endpoints[]` (`url`, `enabled`, `oal_filter` in `all|P1|P1b|P2`, `format`).
- Endpoints must use `https://` without embedded credentials, and `timeout_seconds >= max(connect_timeout_seconds, read_timeout_seconds)`.

### Explainable Offline ML (`ml` / `MLPolicyV2`)

- `mode`: `"off"` | `"shadow"` | `"active"` (default: `"shadow"` — preserves deterministic `v2.0.x` numeric scores and priority tiers while recording `score_trace["ml_aci"]` attributions and Pre-KEV momentum; `"active"` applies bounded uplift). Can be overridden per invocation via `--ml-mode`.
- `max_aci_uplift`: bounded positive adjustment cap in `active` mode (`0.0–2.5`, default `1.25`). Hard CISA KEV, `BOD 26-04` SSVC, and `static_sast_p1_cap` controls always take precedence.
- `pre_kev_threshold`: calibrated Pre-KEV breakout trigger threshold (`0.05–0.99`, default `0.65`).
- `top_k_attributions`: maximum signed token/feature attributions retained per finding in `score_trace["ml_aci"]["ml_attributions"]` (default `5`).
- `aci_model_path` / `pre_kev_model_path`: optional custom signed JSON artifact paths (`null` loads bundled core weights).
- `provider`: `"auto"` | `"core"` | `"onnx"` (default `"auto"`, seamlessly falling back to pure Python core inference when optional `onnxruntime` `[ml]` extra is absent).

## `scoring.json` Reference (`version: v2`)

Maps to `ScoringPolicyV2` (`src/vulnparse_pin/core/config_projector.py`):

- `epss`: monotonic piecewise `breakpoints` (`[[0.0, 0.0], [0.04, 1.8], [0.10, 3.0], [0.50, 4.2], [1.0, 5.0]]`), `use_percentile: true`, cutoffs (`0.04`/`0.10`, percentile `0.90`/`0.95`).
- `evidence_points`: `kev` (`4.5`), `verified_exploit` (`2.0`), `verified_exploit_with_kev` (`0.5`), `heuristic_exploit` (`0.0`).
- `bands`: strictly monotonic `critical` (`12.8`) > `high` (`9.6`) > `medium` (`6.4`) > `low` (`3.2`) >= `0`.
- `risk_ceiling`: `max_raw_risk` (`16.0`), `max_operational_risk` (`10.0`).
- `aggregation`: `asset_score` (`"max"`), `finding_cve_score` (`"stacked_decay"`), `finding_cve_decay` (`0.35`), `finding_cve_max_contributors` (`8`).
- `exposure_track`: Track B (`exposure_weakness`) severity base and `ACI@2.0` uplift parameters.

## `tn_triage.json` Reference (`meta.version: "1"`)

Controls `TopN@2.0` / `TopNPass` (`decay` starting at `1.0`, non-increasing in `[0, 1]`), exposure inference `rules[].when` predicates validated against `allow_predicates`, and `aci` token/uplift settings (`token_mode`, `disabled_core_tokens`, `min_confidence`, `max_uplift`, `asset_uplift_weight`).

## `assets.yaml` & `assets.d/` Reference (`assets.schema.json`)

Passed via `vpp scan --assets <PATH>`, `vpp diff --assets <PATH>`, `vpp export --assets <PATH>`, `vpp ui --assets <PATH>`, `vpp assets audit --assets <PATH>`, `vpp gui --assets <PATH>`, `vpp mcp --assets <PATH>`, or `vpp jira push --assets <PATH>` (upcoming `v2.3`) (and generated or maintained with `vpp assets compile|audit|bootstrap`). `<PATH>` can be either a single `assets.yaml` file or an `assets.d/` overlay directory:

- `version`: `"v1"` | `"v2"`
- `defaults`: fallback `criticality` (`critical|high|medium|low|null`), `internet_facing` (`boolean|null`), `owner`, `env`, `tags`
- `rules[]`: ordered pattern entries (`id` required; optional `asset_id`, `aliases[]`, `cidrs[]`, `hostnames[]`, `uris[]`, `images[]`, `repos[]`, `internet_facing` (`boolean|null`), `criticality` (`critical|high|medium|low|null`), `owner`, `env`, `tags`) matched via 5-tier precedence (`alias` -> `exact` -> longest-prefix `cidr` -> `glob` -> `unmatched_shadow`)
  - **Jira routing tags (upcoming `v2.3`):** Rules carrying `tags.jira_project` (or `tags.jira_project_key`) project directly into `owner_routing` during `vpp jira push --assets` or GUI Jira sync, with optional `tags.jira_owner_email`, `tags.jira_issue_type`, `tags.jira_components` (`;`-delimited), and `tags.jira_labels` (`;`-delimited). For teams maintaining a plain spreadsheet instead of YAML, `vpp jira owners import <owners.csv>` loads `target,jira_project,owner_email` (optional `components,labels,issue_type`), and `vpp jira owners export --format csv|yaml` exports unified routing rules.
- `decisions[]`: optional inline decision entries evaluated alongside `decisions.yaml` / `decisions.d/`

### GitOps Overlay Directory Rules (`assets.d/` & `decisions.d/`)

When `--assets` or `--decisions` points to a directory (`assets.d/` or `decisions.d/`), `discover_yaml_overlay_files()` and the overlay loaders enforce strict deterministic and fail-closed rules (and workspace-scoped `gui_decisions` rows are merged automatically during triage, diff, and Drop & Diff evaluation; see below):

- **Lexicographic discovery:** Only immediate `.yaml` / `.yml` regular files in the directory are loaded, sorted deterministically in lexicographic filename order. Hidden dotfiles (such as `.vpp.lock`, `.gitkeep`, `.DS_Store`) are skipped, and non-YAML regular files are ignored.
- **Unconditional symlink & non-regular rejection:** Symlinks, symlink loops, subdirectories, FIFOs, sockets, and devices with `.yaml`/`.yml` names are rejected fail-closed—even if `--allow-symlinks-read` is passed.
- **Duplicate & conflict rejection (fail-closed):** Duplicate `rules[].id`, duplicate inline `decisions[].id`, duplicate `decisions[].id`, or conflicting `defaults` keys across fragments raise an explicit conflict error instead of silently overriding.
- **Size caps:** Each fragment file is capped at **`32 MiB`** (`33,554,432` bytes), and each overlay directory is capped at **`64 MiB`** aggregate (`67,108,864` bytes).

### Automated `assets.yaml` Compilation & Merge (`vpp assets`)

`vpp assets compile` translates offline CMDB, cloud, or Nmap exports (`netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, `crowdstrike-hosts-json`, `csv`, `nmap-xml`) into schema-valid `v2` `assets.yaml` documents (enforcing a `64 MiB` input cap and rejecting symlinks):

- **`scripts/pull_cmdb_snapshot.py`:** Standalone stdlib-only HTTPS fetcher to pull offline snapshots from ServiceNow (`servicenow`), Qualys CSAM (`qualys`), or CrowdStrike Falcon (`crowdstrike`) using environment credentials (`SERVICENOW_TOKEN` or `SERVICENOW_USER`/`SERVICENOW_PASSWORD`, `QUALYS_USERNAME`/`QUALYS_PASSWORD`, `CROWDSTRIKE_CLIENT_ID`/`CROWDSTRIKE_CLIENT_SECRET`), DNS-pinned IP SSRF protection, zero redirects, `128 MiB` cap, and `0o600` atomic writes before running `vpp assets compile`.
- `--default-private-exposure true|false`: optional fallback for private-only cloud/CMDB assets when exposure is not explicitly tagged (default `None` leaves `internet_facing: null` so unknown posture stays visible in `vpp assets audit`).
- `--column-map FIELD=HEADER`: repeatable CSV header override (for example `--column-map owner=TeamOwner`).
- `--include-inactive`: include stopped, offline, or decommissioned records during `compile`.
- `--merge <PATH>`: idempotently merge `compile` or `bootstrap` rules into an existing `assets.yaml`, preserving `defaults`, inline `decisions`, hand-authored rules, and manually pinned `criticality`/`internet_facing`/`owner` fields unless `--overwrite-pinned` is passed.
- `vpp gui --assets <PATH>` (with `--allow-write`) can also promote unmatched shadow assets directly into `assets.yaml` or `assets.d/`, recording a hash-chained `GUI_ASSET_RULE_PROMOTED` ledger event (or preview read-only via `Export GitOps assets.d/ YAML`).

## `decisions.yaml` & `decisions.d/` Reference (`decisions.schema.json`)

Passed via `vpp scan --decisions <PATH>`, `vpp diff --decisions <PATH>`, `vpp export --decisions <PATH>`, `vpp ui --decisions <PATH>`, `vpp gui --decisions <PATH>`, or `vpp mcp --decisions <PATH>`, or updated via `vpp defer` (`--run-id` targets a specific run when refreshing `--db`, defaulting to the latest run; `--output-fragment` / `--fragment-dir` emits standalone fragments for PR review without mutating `--decisions` or `.vpp.db`):

- `version`: `"v1"` | `"v2"`
- `decisions[]`: entries with `id`, `cve_or_rule_id`, `status` (`deferred|accepted|mitigated`), `rationale`, optional `asset_id` / `asset_pattern` (glob), `owner`, `created_at`, `expires_at`, and `assumptions`:
  - `in_kev` (`boolean | null`)
  - `max_epss` (`0.0–1.0`)
  - `max_epss_percentile` (`0.0–1.0`)
  - `internet_facing` (`boolean | null`)
  - `max_cvss` (`0.0–10.0`)

### Workspace-Scoped `gui_decisions` (Upcoming `v2.3`)

Decisions saved from the `vpp gui --allow-write` **Dismiss / Snooze Drawer** (`POST /api/workflows/dismiss`) are stored in the DuckDB `gui_decisions` table (`mode`: `'vex_dismiss'` OpenVEX `not_affected` or `'snooze'` `1..365`-day `accepted`/`deferred` entry) and emit hash-chained `GUI_DECISION_RECORDED` ledger events:

- **Automatic Merging & VEX Conflict Parity:** `snooze` rows auto-merge with file-based `decisions.yaml` / `decisions.d/` registries, and `vex_dismiss` rows auto-merge with `--vex` statements via canonical `load_vex_registry_from_db()` across triage, diff, and Drop & Diff—preserving fail-closed `VEX_CONFLICT_OVERRIDE` protections whenever active exploitation or statutory P1 evidence contradicts a dismissal.
- **1-Click Read-Only Export:** Call `GET /api/workflows/decisions/export?format=yaml` (requires `X-VPP-CSRF` and valid `Sec-Fetch-Site`) to download `snooze` rows as GitOps `decisions.d/` YAML (`vpp_gui_decisions.yaml`), or `?format=openvex` to download `vex_dismiss` rows as OpenVEX v0.2.0 JSON (`vpp_gui_decisions.openvex.json`) for PR review and version control.

## Environment Variable Reference

| Variable | Purpose |
| --- | --- |
| `VP_FEED_CACHE_HMAC_KEY` | HMAC-SHA256 key for `FeedCacheManager` `.integrity.json` sidecars |
| `VP_SQLITE_HMAC_KEY` | HMAC-SHA256 key for all 6 SQLite `.sig.json` caches (`nvd`, `epss`, `kev`, `ghsa`, `osv`, `vulncheck_euvd`) |
| `VP_GHSA_TK` / `GITHUB_TOKEN` | GitHub PAT for online GHSA advisory prefetch |
| `VP_WEBHOOK_HMAC_KEY` | Default HMAC-SHA256 signing key for webhook deliveries (`signing_key_env`) |
| `VP_HANDOFF_HMAC_KEY` | Default HMAC-SHA256 signing/verification key for `RemediationHandoff@1.0` payloads (`--handoff-hmac-env`) |
| `VP_TRIAGE_HMAC_KEY` | Default HMAC-SHA256 signing/verification key for BOD 26-04 `TriageEvidenceManifest@1.0` bundles (`--triage-hmac-env`; required when `--require-hmac` is set) |
| `VULNCHECK_API_TOKEN` | Default API token for online VulnCheck KEV++ sync (`--vulncheck-token-env`) |
| `JIRA_API_TOKEN` | Runtime Jira API token for Basic Auth when `--auth-mode env` is used (or fallback if optional `vulnparse-pin[jira]` keyring support is unavailable; upcoming `v2.3`) |
| `VPP_JIRA_CA_BUNDLE` | Optional path to a regular, non-symlink custom TLS CA bundle file for Jira HTTPS verification (upcoming `v2.3`) |
| `VP_MODEL_HMAC_KEY` | Optional HMAC-SHA256 signing/verification key for ML model `.sig.json` manifests |
| `VPP_DUCKDB_MEMORY_LIMIT` | Optional DuckDB memory limit applied on `.vpp.db` connections (e.g. `512MB`, `4GiB`, `12GB`) |
| `VPP_DUCKDB_THREADS` | Optional DuckDB worker thread limit (`1..256`) applied on `.vpp.db` connections |
| `VULNPARSE_PIN_PORTABLE` | Truthy (`1`/`true`/`yes`/`on`) enables `--portable` `./data/` layout |

## Related deep dives

- [ML Calibration and Benchmarks](ML%20Calibration%20and%20Benchmarks.md)
- [ADR-0003: Agentic MCP Server & SEP-1865 UI](adr/ADR-0003-mcp-agentic-seam.md)
- [ADR-0004: Explainable Offline ML Seam](adr/ADR-0004-explainable-offline-ml.md)

- [Config Seam Contract](Config%20Seam%20Contract.md)
- [Caching Deep Dive](Caching%20Deep%20Dive.md)
- [Runtime Policy Deep Dive](Runtime%20Policy%20Deep%20Dive.md)
- [Nmap Context Deep Dive](Nmap%20Context%20Deep%20Dive.md)
- [Enrichment Deep Dive](Enrichment%20Deep%20Dive.md)
