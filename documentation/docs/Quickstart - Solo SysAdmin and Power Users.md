# 5-Minute Quickstart: Solo SysAdmin & Power Users

Turn scattered Nessus, OpenVAS, Trivy, Nuclei, and Nmap exports into one short, defensible patch list on a single workstation—with **no servers, no SaaS accounts, no telemetry, and no database administration**.

**Who this is for:** Solo sysadmins, homelab and self-hosted operators, small-IT defenders, and security power users who want fast answers to *"What should I patch first this weekend?"* without wrestling with giant CSV spreadsheets.

**What you'll have in 5 minutes:**

- A single local `.vpp.db` workspace and `vpp.toml` config that deduplicates overlapping scanner findings without repeating path flags.
- Starter `assets.d/` and `decisions.d/` folders so public-facing hosts outrank isolated internal LAN/VLAN systems.
- A ranked patch shortlist (`patch_plan.md`) and interactive offline What-If simulator (`simulator.html`).
- A browser workbench (`vpp gui`) to explore findings, record guarded exceptions, and verify next week's re-scan.

---

## Minute 1 — Install & Sanity-Check Offline

Install `vulnparse-pin` with `pipx` (the core install already includes the zero-dependency localhost browser GUI `vpp gui`, `vpp simulate`, `vpp assets`, and `vpp triage`—add `[ui]` only if you also want the Textual terminal UI `vpp ui`):

```bash
pipx install vulnparse-pin
# Optional: include the Textual terminal UI (`vpp ui`)
# pipx install "vulnparse-pin[ui]"
```

Run the 2-second offline demo to confirm everything works on your machine and preview the 8-tab browser workbench at `http://127.0.0.1:8787`:

```bash
vpp demo --gui
```

Then initialize your personal workspace once so daily `vpp scan`, `vpp gui`, and `vpp export` commands work without repeating `--db`, `--assets`, `--decisions`, or `--output-dir` flags:

```bash
# Creates vpp.toml (profile = "default", output_dir = "reports", default_export_format = "dossier-html")
# plus starter assets.d/ and decisions.d/ overlay directories
vpp init --non-interactive --persona sysadmin
# Or run bare `vpp init` on an interactive terminal for the 5-question setup wizard
```

*(Prefer single `assets.yaml` and `decisions.yaml` files instead of overlay directories? Pass `--assets assets.yaml --decisions decisions.yaml` to `vpp init`, or pick them in the interactive prompt. Inspect effective defaults anytime with `vpp config show`.)*

See [Installation](Installation.md) for Homebrew, signed APT/RPM packages, and Docker options.

---

## Minute 2 — Combine Local Scanner Reports & Bootstrap Your Asset Inventory

Point `vpp scan` at whichever scanner exports you already have (Nessus, OpenVAS, Qualys, Trivy/Grype/Semgrep SARIF, Nuclei JSONL, or OCSF) plus an optional Nmap XML scan so open ports confirm network reachability (`vpp.toml` already supplies `.vpp.db`, `assets.d/`, and `decisions.d/`):

```bash
vpp scan homelab.nessus containers.trivy.sarif \
  --nmap lan_nmap.xml \
  --run-id week1 \
  --output-dossier out/dossier \
  --output-runmanifest out/runmanifest.json
```

**Why this matters:** `vpp` merges duplicate alerts across scanners into one local `0o600` DuckDB file (`.vpp.db`), hydrates local threat-intelligence caches (CISA KEV, FIRST EPSS v5, NVD CVSS, Exploit-DB), and writes an offline HTML/Markdown Decision Defense Dossier (`out/dossier.html`) plus a tamper-evident `out/runmanifest.json`.

Next, bootstrap a reviewable asset rule fragment inside `assets.d/` directly from the hosts your scanners just discovered:

```bash
vpp assets bootstrap --all-assets --output assets.d/10-discovered.yaml
```

Open `assets.d/10-discovered.yaml` and mark which hosts are `internet_facing: true` (for example, your reverse proxy or VPN box) versus internal-only (`internet_facing: false`), along with `criticality` (`critical`, `high`, `medium`, `low`). Future scans automatically pick up `assets.d/` from `vpp.toml` and weight exposed systems higher than isolated homelab VLANs.

---

## Minute 3 — Find the Shortest Patch List (`vpp simulate` & `vpp gui`)

Instead of reading hundreds of CVE rows one by one, ask `vpp` for the smallest set of package upgrades or container rebuilds that clears your urgent risk:

```bash
# Shortest action list to eliminate all CISA KEV findings (uses .vpp.db from vpp.toml)
vpp simulate --goal clear-kev --output-md out/patch_plan.md

# Or find the fewest actions to cut 80% of total risk and export an interactive offline HTML simulator
vpp simulate --goal risk-pct --target-risk-pct 80 \
  --output-md out/top80_plan.md \
  --output-html out/simulator.html
```

Launch the localhost browser workbench to inspect the exact score breakdown (`score_trace`), test counterfactual patch checkboxes in **2. What-If Simulator**, and tag any unmatched hosts in **4. Assets & Shadow IT**:

```bash
# Inside your initialized vpp.toml workspace, no path flags are needed:
vpp gui

# Or pass explicit paths when outside an initialized workspace:
vpp gui --db .vpp.db --assets assets.d/ --decisions decisions.d/
```

> [!TIP]
> Want to save Shadow-IT tags, record deferrals, or compile triage kits right from your browser instead of typing flags? Start the workbench with `--allow-write --workspace-root .`:
>
> ```bash
> vpp gui --allow-write --workspace-root .
> ```
>
> Tab **8. Forensic Triage** shows a live **Copy CLI** command for every triage workflow, while Tabs **3. Findings & Trace** and **4. Assets & Shadow IT** let you copy reviewable GitOps YAML fragments directly.

---

## Minute 4 — Defer Exceptions With Automatic Safety Rails

Have a legacy NAS or isolated backup box you cannot patch today? Record a time-bound, condition-checked exception instead of relying on memory. On a local interactive terminal, simply run bare **`vpp defer`** to launch the guided **Interactive Deferral Wizard**—it defaults to Option 1 (writing a standalone fragment under `decisions.d/<id>.yaml` with zero DB write), shows a confirmation preview, and prints the exact reproducible `vpp defer --non-interactive ...` CLI command for your notes or audit log.

Or run it directly with flags:

```bash
vpp defer \
  --non-interactive \
  --asset "nas-*" \
  --id CVE-2024-12345 \
  --status mitigated \
  --owner "sysadmin" \
  --rationale "Isolated backup VLAN; SMBv1 disabled at firewall" \
  --expires 2027-03-01 \
  --in-kev false \
  --max-epss 0.10 \
  --fragment-dir decisions.d/
```

**Why this matters:** If that CVE is later added to CISA KEV or its EPSS exploitation probability crosses `0.10`, `vpp` automatically flags the exception as a **stale assumption** on your next scan so silent risks cannot stay hidden.

---

## Minute 5 — Re-Scan Next Week & Catch Drift

After applying your top patches next week, ingest the new exports into the same `.vpp.db` file with a new `--run-id`, compare the two runs, and verify your evidence manifest:

```bash
vpp scan homelab_week2.nessus containers_week2.trivy.sarif \
  --nmap lan_nmap.xml \
  --run-id week2

# Highlight newly introduced risks, closed items, and any invalidated exceptions
vpp diff --base week1 --target week2 \
  --fail-on stale-assumption \
  --output-md out/weekly_delta.md

# Confirm zero tampering across your saved RunManifest and dossier artifacts
vpp verify out/runmanifest.json
```

*(Working in an air-gapped homelab or offline jumpbox? Run `vpp intel sync` once while online, then pass `--offline` on `vpp scan` and `vpp diff`.)*

---

## Tailoring Defaults to Your Environment

VulnParse-Pin ships with practical defaults, and you can adjust them whenever your environment's priorities differ:

- **Exposure & business criticality:** Tune `assets.d/10-discovered.yaml` (or add more fragments under `assets.d/`) so edge servers, identity hosts, and isolated lab VMs reflect real-world blast radius.
- **Exception guardrails:** Adjust `--expires`, `--max-epss`, `--in-kev`, and `--internet-facing` thresholds on fragments inside `decisions.d/`.
- **Scoring & runtime tuning:** Customize `config.yaml`, `scoring.json`, and `--ml-mode` (`off`, `shadow`, or `active`)—see [Configs](Configs.md) and [Usage](Usage.md).

> [!IMPORTANT]
> **Assistive Guide Only — Independent Validation Required:** VulnParse-Pin is a decision-support prioritization tool, not a guarantee of security or safe change execution. Risk scores, ML signals, and What-If patch plans depend on the scanner outputs and asset rules you supply. Always verify findings, review vendor release notes, and test updates against backups or staging systems before patching production services.

---

## Next Steps

- [Getting Started In 5 Minutes](Getting%20Started%20In%205%20Minutes.md) — Core installation and 2-second offline demo overview
- [Operator Tutorial](Operator%20Tutorial.md) — Deeper walkthrough of multi-scanner fusion, TUI shortcuts, and dossier review
- [Output Interpretation](Output%20Interpretation.md) — Reading Decision Defense Dossiers, `score_trace`, and remediation plans
- [Workflow Examples](Workflow%20Examples.md) — Copy-pasteable weekly drift and offline automation patterns
- [Troubleshooting](Troubleshooting.md) — Quick fixes for local permissions, offline intel caches, and GUI startup
