# Socket Security CLI: Full Reference

> This is the comprehensive reference document.  
> For first-time setup and common workflows, start with [`../README.md`](../README.md).

The Socket Security CLI was created to enable integrations with other tools like GitHub Actions, Buildkite, GitLab, Bitbucket, local use cases and more. The tool will get the head scan for the provided repo from Socket, create a new one, and then report any new alerts detected. If there are new alerts with blocking actions it'll exit with a non-Zero exit code.

## Quick Start

The CLI now features automatic detection of git repository information, making it much simpler to use in CI/CD environments. Most parameters are now optional and will be detected automatically from your git repository.

### Minimal Usage Examples

**GitHub Actions:**
```bash
socketcli --target-path $GITHUB_WORKSPACE --scm github --pr-number $PR_NUMBER
```

**Buildkite:**
```bash
socketcli --target-path ${BUILDKITE_BUILD_CHECKOUT_PATH:-.} --scm api --pr-number ${BUILDKITE_PULL_REQUEST:-0}
```

**GitLab CI:**
```bash
socketcli --target-path $CI_PROJECT_DIR --scm gitlab --pr-number ${CI_MERGE_REQUEST_IID:-0}
```

**Bitbucket Pipelines:**
```bash
socketcli --target-path $BITBUCKET_CLONE_DIR --scm api --pr-number ${BITBUCKET_PR_ID:-0}
```

**Local Development:**
```bash
socketcli --target-path ./my-project
```

The CLI will automatically detect:
- Repository name from git remote
- Branch name from git
- Commit SHA and message from git
- Committer information from git
- Default branch status from git and CI environment
- Changed files from git commit history

## CI/CD Workflow Examples

CI/CD-focused usage and platform examples are documented in [`ci-cd.md`](ci-cd.md).
Pre-configured workflow files are in [`../workflows/`](../workflows/).

## Monorepo Workspace Support

> **Note:** If you're looking to associate a scan with a named Socket workspace (e.g. because your repo is identified as `org/repo`), see the [`--workspace` flag](#repository) instead. The `--workspace-name` flag described in this section is an unrelated monorepo feature.

The Socket CLI supports scanning selected directories within a monorepo while preserving git context from the repository root. Scan scope is controlled by `--target-path` and `--sub-path`; CI workflow path filters and the CLI's changed-file detection do not narrow the manifests uploaded after a scan starts.

### Key Features

- **Target path**: Supplies repository/Git context and is the discovery root when no `--sub-path` is present
- **Multiple Sub-paths**: Restrict discovery to those directories, but combine every repeated `--sub-path` into one upload and one server-side dependency graph
- **Git Context Preserved**: Repository metadata (commits, branches, etc.) comes from the main target-path
- **Workspace Naming**: Use a stable, unique `--workspace-name` for each independently scanned logical workspace; it suffixes the repository slug and therefore gives that workspace its own repository head/baseline

`--workspace` is different: it sends Socket organization workspace context with the full-scan API request. It does not narrow client-side filesystem discovery, split the upload into independent scans, or change the repository suffix. Backend policy/routing for that workspace remains server-owned.

> **Performance consequence:** If the goal is smaller independently resolvable graphs, run one CLI invocation per logical workspace, with a distinct `--workspace-name`. Adding several unrelated directories to one command with repeated `--sub-path` flags still asks the backend to resolve one combined graph.

Normal scan logs include the effective repository and Socket workspace context,
repository-relative discovery roots, aggregate manifest count, and selected baseline.
Individual manifest paths remain opt-in through `--save-submitted-files-list`.

### Choosing a scan layout

`--sub-path` and `--workspace-name` support two layouts, and picking between them
is a trade-off rather than a preference. There is no third option today.

**One combined scan** — a single invocation, no `--workspace-name`, with
`--target-path` at the repository root or several repeated `--sub-path` values
sharing one workspace name:

- One dashboard entry for the repository, named after the repository
- One server-side dependency graph covering everything that was uploaded
- Alerts are **not** broken out by component, so a finding does not tell you which
  part of the monorepo introduced it
- Transitive findings can surface without a clear owning component, because the
  combined graph has no component boundaries to attribute them to

**One scan per component** — a separate invocation per component, each with its
own `--sub-path` and a distinct `--workspace-name`:

- Per-component alerts, baselines, and policy
- Each component gets its own dependency graph, which is also the faster option
  (see the performance note above)
- But `--workspace-name` suffixes the repository slug, so *N* components produce
  *N* separate entries in the dashboard's repository list

The second point is what makes this a real choice: a monorepo with a dozen or more
independently scanned components produces a dozen or more repository entries, which
gets hard to navigate as the list grows. A single consolidated entry that still
preserves per-component attribution is a known request and is not available today.

Rules of thumb:

- **Few components, or components that share a release cycle** — use one combined
  scan and accept coarser attribution.
- **Many components, or components with different owners or policies** — use
  per-component scans and accept the extra dashboard entries. Per-component policy
  is only possible in this layout.
- **Components that are genuinely one application** — group them under a single
  `--workspace-name`, as in the first example below. Grouping is per logical
  application, not per directory.

### Usage Examples

**Scan several directories that belong to one logical application:**
```bash
socketcli --target-path /path/to/monorepo \
          --sub-path frontend \
          --sub-path backend \
          --sub-path services/api \
          --workspace-name main-app
```

**GitHub Actions for monorepo workspace:**
```bash
socketcli --target-path $GITHUB_WORKSPACE \
          --sub-path packages/web \
          --sub-path packages/mobile \
          --workspace-name mobile-web \
          --scm github \
          --pr-number $PR_NUMBER
```

This will:
- Scan manifest files in `./packages/web/` and `./packages/mobile/`
- Combine them into a single workspace scan
- Create a repository in Socket named like `my-repo-mobile-web`
- Preserve git context (commits, branch info) from the repository root

**Create independent frontend and backend scans:**
```bash
socketcli --target-path /path/to/monorepo \
          --sub-path frontend \
          --workspace-name frontend

socketcli --target-path /path/to/monorepo \
          --sub-path backend \
          --workspace-name backend
```

These are two full-scan uploads, two server-side graphs, and two repository head/baseline sequences. In CI they can run as separate matrix jobs. See [GitHub Actions: scan changed monorepo workspaces independently](ci-cd.md#github-actions-scan-changed-monorepo-workspaces-independently).

**Generate GitLab Security Dashboard report:**
```bash
socketcli --enable-gitlab-security \
          --repo my-repo \
          --target-path .
```

This will:
- Scan all manifest files in the current directory
- Generate a GitLab-compatible Dependency Scanning report
- Save to `gl-dependency-scanning-report.json`
- Include all actionable security alerts (error/warn level)

**Save SARIF report to file (e.g. for GitHub Code Scanning, SonarQube, or VS Code):**
```bash
socketcli --sarif-file results.sarif \
          --repo my-repo \
          --target-path .
```

**Multiple output formats:**
```bash
socketcli --enable-json \
          --sarif-file results.sarif \
          --enable-gitlab-security \
          --repo my-repo
```

This will simultaneously generate:
- JSON output to console
- SARIF report to `results.sarif` (and stdout)
- GitLab Security Dashboard report to `gl-dependency-scanning-report.json`

> **Note:** `--enable-sarif` prints SARIF to stdout only. Use `--sarif-file <path>` to save to a file (this also implies `--enable-sarif`). Use `--sarif-reachability` (requires `--reach` when not `all`) to filter by reachability state. Use `--sarif-scope diff|full` to choose between diff alerts (default) and full reachability facts scope. These flags are independent from `--enable-gitlab-security`, which produces a separate GitLab-specific Dependency Scanning report.
>
> In diff scope, `--strict-blocking` expands selection to include `new + unchanged` diff alerts for evaluation/output paths.
>
> SARIF scope examples:
> - Diff-only reachable findings: `socketcli --reach --sarif-file out.sarif --sarif-scope diff --sarif-reachability reachable`
> - Full reachability scope, reachable only: `socketcli --reach --sarif-file out.sarif --sarif-scope full --sarif-reachability reachable`
> - Full reachability scope, all reachability states: `socketcli --reach --sarif-file out.sarif --sarif-scope full`
> - Dashboard-style grouping (one result per alert key): `socketcli --reach --sarif-file out.sarif --sarif-scope full --sarif-grouping alert --sarif-reachability reachable`
>
> In `--sarif-scope full` mode with `--sarif-file`, SARIF JSON is written to file and stdout JSON is suppressed to avoid oversized CI logs.

### Requirements

- Both `--sub-path` and `--workspace-name` must be specified together
- `--sub-path` can be used multiple times to include multiple directories
- Repeated `--sub-path` values are combined into one scan; they do not create independent workspace scans
- All specified sub-paths must exist within the target-path

## Usage

```` shell
socketcli [-h] [--api-token API_TOKEN] [--repo REPO] [--workspace WORKSPACE] [--repo-is-public] [--branch BRANCH] [--integration {api,github,gitlab,azure,bitbucket}]
          [--config <path>]
          [--owner OWNER] [--pr-number PR_NUMBER] [--commit-message COMMIT_MESSAGE] [--commit-sha COMMIT_SHA] [--committers [COMMITTERS ...]]
          [--base-scan-id BASE_SCAN_ID | --base-commit-sha BASE_COMMIT_SHA]
          [--target-path TARGET_PATH] [--sbom-file SBOM_FILE] [--license-file-name LICENSE_FILE_NAME] [--save-submitted-files-list SAVE_SUBMITTED_FILES_LIST]
          [--save-manifest-tar SAVE_MANIFEST_TAR] [--files FILES] [--sub-path SUB_PATH] [--workspace-name WORKSPACE_NAME]
          [--excluded-ecosystems EXCLUDED_ECOSYSTEMS] [--exclude-paths EXCLUDE_PATHS] [--include-dirs INCLUDE_DIRS] [--default-branch | --no-default-branch] [--generate-license] [--enable-debug]
          [--enable-json] [--enable-sarif] [--sarif-file <path>] [--sarif-scope {diff,full}] [--sarif-grouping {instance,alert}] [--sarif-reachability {all,reachable,potentially,reachable-or-potentially}] [--enable-gitlab-security] [--gitlab-security-file <path>]
          [--disable-overview] [--exclude-license-details] [--allow-unverified] [--disable-security-issue]
          [--ignore-commit-files] [--disable-blocking] [--disable-ignore] [--enable-diff] [--scm SCM] [--timeout TIMEOUT] [--include-module-folders]
          [--reach] [--reach-version REACH_VERSION] [--reach-analysis-timeout REACH_ANALYSIS_TIMEOUT]
          [--reach-analysis-memory-limit REACH_ANALYSIS_MEMORY_LIMIT] [--reach-concurrency REACH_CONCURRENCY] [--reach-ecosystems REACH_ECOSYSTEMS]
          [--reach-min-severity <level>] [--reach-skip-cache] [--reach-disable-analytics] [--reach-detailed-analysis-log-file]
          [--reach-use-only-pregenerated-sboms] [--reach-debug] [--reach-disable-external-tool-checks] [--reach-disable-dependency-downloads]
          [--reach-incomplete-analysis-as-error] [--reach-continue-on-analysis-errors]
          [--reach-output-file REACH_OUTPUT_FILE] [--only-facts-file] [--version]
````

If you don't want to provide the Socket API Token every time then you can use the environment variable `SOCKET_SECURITY_API_TOKEN`

### Parameters

#### Authentication
| Parameter   | Required | Default | Description                                                                       |
|:------------|:---------|:--------|:----------------------------------------------------------------------------------|
| `--api-token` | False    |         | Socket Security API token (can also be set via SOCKET_SECURITY_API_TOKEN env var) |

The token is read from the first of these that is set, then from `--api-token`:

1. `SOCKET_SECURITY_API_KEY`
2. `SOCKET_SECURITY_API_TOKEN`
3. `SOCKET_API_KEY`
4. `SOCKET_API_TOKEN`

This repository's examples use `SOCKET_SECURITY_API_TOKEN`, and the CI/CD guides on
docs.socket.dev use `SOCKET_SECURITY_API_KEY`. Either works. If both are set,
`SOCKET_SECURITY_API_KEY` wins.

> **Token permissions:** the CLI needs more than scan-creation access. Most missing
> scopes fail the run, and a token without the `diff-scans` scopes falls back with only
> a warning. See [`troubleshooting.md#api-token-permissions`](troubleshooting.md#api-token-permissions)
> for the scopes to grant, the API calls a run makes, and which flags add to them.

#### Repository
| Parameter        | Required | Default | Description                                                                                                       |
|:-----------------|:---------|:--------|:------------------------------------------------------------------------------------------------------------------|
| `--repo`           | False    | *auto*  | Repository slug in Socket, without the owner: `my-repo`, not `my-org/my-repo`. Auto-detected from the git remote. A value containing `/` is rejected; use `--workspace` for the owner. |
| `--workspace`      | False    |         | The Socket workspace to associate the scan with (e.g. `my-org` in `my-org/my-repo`). Also scopes repository lookup and creation to that workspace. See note below. |
| `--repo-is-public` | False    | False   | If set, flags a new repository creation as public. Defaults to false.                                            |
| `--integration`    | False    | api     | Integration type (api, github, gitlab, azure, bitbucket). When omitted, `--scm github` or `--scm gitlab` implies the matching integration. |
| `--owner`          | False    |         | Name of the integration owner, defaults to the socket organization slug                                          |
| `--branch`         | False    | *auto*  | Branch name (auto-detected from git)                                                                             |
| `--committers`     | False    | *auto*  | Committer(s) to filter by (auto-detected from git commit)                                                        |

> **`--workspace` vs `--workspace-name`** — these are two distinct flags for different purposes:
>
> - **`--workspace <string>`** maps to the Socket API's `workspace` query parameter on `CreateOrgFullScan`. Use it when your repository belongs to a named Socket workspace (e.g. an org with multiple workspace groups). Example: `--repo my-repo --workspace my-org`. The workspace also scopes repository lookup and creation, so the CLI finds and creates the repository in that workspace. Without this flag, scans are created without workspace context and may not appear under the correct workspace in the Socket dashboard.
>
> - **`--workspace-name <string>`** is a monorepo feature. It appends a suffix to the repository slug to create a unique name in Socket (e.g. `my-repo-frontend`). It must always be paired with `--sub-path` and has nothing to do with the API `workspace` field. See [Monorepo Workspace Support](#monorepo-workspace-support) below.

#### Pull Request and Commit
| Parameter        | Required | Default | Description                                    |
|:-----------------|:---------|:--------|:-----------------------------------------------|
| `--pr-number`      | False    | *auto*   | Pull request number. Auto-detected in GitHub Actions, GitLab CI, and Azure Pipelines; explicitly passing `0` disables detection. |
| `--commit-message` | False    | *auto*  | Commit message (auto-detected from git)       |
| `--commit-sha`     | False    | *auto*  | Commit SHA (auto-detected from git)           |
| `--base-scan-id`   | False    |         | Full scan ID to diff against, overriding the repository's head scan as the baseline. Mutually exclusive with `--base-commit-sha` |
| `--base-commit-sha`| False    |         | Commit SHA to prefer as the diff baseline, overriding the repository's head scan. The CLI uses its most recent matching full scan or the nearest scanned first-parent ancestor within 100 local commits. It errors (exit code 3, or `--exit-code-on-api-error`) if no scanned ancestor is reachable. Also sets the range changed-file detection reads, so a manifest changed anywhere between this commit and HEAD is seen. Mutually exclusive with `--base-scan-id` |

> **Diffing against the merge base** — by default, PR scans are diffed against the repository's latest matching head scan, which may include newer default-branch commits than your PR branched from. To prefer the commit your PR is based on, compute the merge base and pass it as the baseline:
>
> ```shell
> BASE_SHA=$(git merge-base origin/main HEAD)
> socketcli --pr-number 123 --base-commit-sha "$BASE_SHA"
> ```
>
> `--base-commit-sha` does not create a scan of that commit. The CLI first looks for the newest non-temporary scan matching the repository, workspace, scan type, and exact commit. If the exact commit was not scanned, it walks up to 100 first-parent commits from that SHA in the local checkout and uses the nearest matching scanned ancestor. It logs a warning with the selected commit and distance because this produces a wider diff than the merge base.
>
> Supplying `--base-commit-sha` also widens the range the CLI reads when deciding whether any manifest changed. Without it, and outside a recognized CI pull request or merge request, the CLI sees only the current commit, so a pull request whose manifest changed in an earlier commit is treated as a source-only change and the comparison is skipped. If the base commit cannot be resolved in the local checkout, the CLI warns and falls back to the current commit alone; deepen the clone or fetch the base commit to compare the full range.
>
> Run `socketcli` regularly on the default branch so recent ancestors have scans. PR checkouts must also retain the merge base and enough first-parent history; shallow clones can shorten the search. Gaps are expected when CI cancels intermediate builds, commits use `[skip ci]`, pipelines are path-filtered, or the merge base predates your Socket rollout.
>
> If no scanned ancestor is reachable within the local 100-commit walk, the CLI **fails** (exit code 3, or your `--exit-code-on-api-error` value; exit 0 with `--disable-blocking`) instead of silently falling back to the repository head. API or permission failures also fail rather than being treated as a missing exact scan.
>
> **Optional exact-baseline backfill** — if the wider ancestor fallback is not acceptable, the PR job can create the missing exact baseline before scanning:
>
> ```shell
> BASE_SHA=$(git merge-base origin/main HEAD)
> # Create the baseline only if Socket doesn't have one for this commit yet
> # (check: GET /orgs/{org}/full-scans?repo=<repo>&commit_hash=$BASE_SHA&per_page=1)
> git checkout "$BASE_SHA"
> socketcli --branch main --disable-blocking
> git checkout -
> socketcli --pr-number 123 --base-commit-sha "$BASE_SHA"
> ```
>
> Run the baseline step with `--disable-blocking` (findings on the default branch must not fail the PR job) and an explicit `--branch`, since branch auto-detection is unreliable at a detached HEAD. Without this step, the CLI automatically uses the nearest scanned ancestor.
>
> Buildkite users with dynamically generated pipelines: see [Merge-base baselines in Buildkite](ci-cd.md#merge-base-baselines-in-buildkite-dynamic-pipelines) for generation-time vs. step-time guidance.

#### Path and File
| Parameter                   | Required | Default               | Description                                                                                                                                                                      |
|:----------------------------|:---------|:----------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `--target-path`               | False    | ./                    | Target path for analysis                                                                                                                                                         |
| `--sbom-file`                 | False    |                       | SBOM file path                                                                                                                                                                   |
| `--license-file-name`         | False    | `license_output.json` | Name of the file to save the license details to if enabled                                                                                                                       |
| `--save-submitted-files-list` | False    |                       | Save list of submitted file names to JSON file for debugging purposes                                                                                                            |
| `--save-manifest-tar`         | False    |                       | Save all manifest files to a compressed tar.gz archive with original directory structure                                                                                         |
| `--files`                     | False    | *auto*                | Files to analyze (JSON array string). Auto-detected from git commit changes when not specified                                                                                   |
| `--sub-path`                  | False    |                       | Sub-path within target-path for manifest file scanning (can be specified multiple times). All sub-paths are combined into a single workspace scan while preserving git context from target-path. Must be used with `--workspace-name` |
| `--workspace-name`            | False    |                       | Workspace name suffix to append to repository name (repo-name-workspace_name). Must be used with `--sub-path`                                                                     |
| `--excluded-ecosystems`       | False    | []                    | List of ecosystems to exclude from analysis (JSON array string). You can get supported files from the [Supported Files API](https://docs.socket.dev/reference/getsupportedfiles) |
| `--exclude-paths`             | False    |                       | Comma-separated paths/globs to exclude from **both** manifest discovery (every scan) **and** reachability analysis (e.g. `tests/**,packages/legacy,*.spec.ts`). Patterns are scan-root-relative, case-sensitive globs where `*` does not cross `/` and `**` does. Supersedes `--reach-exclude-paths`. |
| `--include-dirs`              | False    |                       | Comma-separated directory **names** that are excluded from manifest discovery by default but should be scanned (e.g. `build,dist`). Names are matched against any path segment, mirroring the default exclude list (`node_modules`, `bower_components`, `jspm_packages`, `__pycache__`, `.venv`, `venv`, `build`, `dist`, `.tox`, `.mypy_cache`, `.pytest_cache`, `*.egg-info`, `vendor`). Use this when manifest files live under a normally-ignored folder, e.g. `build/requirements.txt`. |

#### Branch and Scan Configuration
| Parameter                | Required | Default | Description                                                                                           |
|:-------------------------|:---------|:--------|:------------------------------------------------------------------------------------------------------|
| `--default-branch`         | False    | *auto*  | Make this branch the default branch (auto-detected from git and CI environment when not specified)   |
| `--no-default-branch`      | False    | False   | Prevent the scan from changing the repository's default branch or updating a branch head, whatever git or the CI environment detects. Mutually exclusive with `--default-branch`. See [Default Branch Detection](#default-branch-detection) |
| `--include-module-folders` | False    | False   | Includes supported manifests found under `node_modules`, `bower_components`, and `jspm_packages` in manifest discovery. Equivalent to `--include-dirs node_modules,bower_components,jspm_packages`. Other discovery exclusions still apply. For an inventory of installed packages, see [Packages installed outside the lockfile](troubleshooting.md#packages-installed-outside-the-lockfile). |

#### Output Configuration
| Parameter                 | Required | Default | Description                                                                       |
|:--------------------------|:---------|:--------|:----------------------------------------------------------------------------------|
| `--generate-license`        | False    | False   | Generate license information                                                      |
| `--enable-debug`            | False    | False   | Enable debug logging                                                              |
| `--enable-json`             | False    | False   | Output in JSON format                                                             |
| `--enable-sarif`            | False    | False   | Enable SARIF output of results instead of table or JSON format (prints to stdout) |
| `--sarif-file`              | False    |         | Output file path for SARIF report (implies --enable-sarif). Use this to save SARIF output to a file for upload to GitHub Code Scanning, SonarQube, VS Code, or other SARIF-compatible tools |
| `--sarif-scope`             | False    | diff    | SARIF source scope: `diff` for net-new diff alerts, or `full` for full reachability facts scope (requires --reach for full) |
| `--sarif-grouping`          | False    | instance| SARIF grouping mode: `instance` (one entry per package/version/advisory instance) or `alert` (grouped alert-style output, full scope only) |
| `--sarif-reachability`      | False    | all     | SARIF reachability selector: `all`, `reachable`, `potentially`, or `reachable-or-potentially` (requires --reach when not `all`) |
| `--enable-gitlab-security`  | False    | False   | Enable GitLab Security Dashboard output format (Dependency Scanning report)       |
| `--gitlab-security-file`    | False    | gl-dependency-scanning-report.json | Output file path for GitLab Security report                |
| `--disable-overview`        | False    | False   | Disable overview output                                                           |
| `--exclude-license-details` | False    | False   | Exclude license details from the diff report (boosts performance for large repos) |
| `--version`                 | False    | False   | Show program's version number and exit                                            |

#### Scan IDs and links in Socket JSON

Use `diff_scan_id` to find the comparison. Use `old_scan_id` and
`new_scan_id` to find the two scans. Open them with `old_scan_url` and
`new_scan_url`. A missing ID or link is `null`.

`full_scan_id` still holds the new scan ID or the code for a skipped scan.
`report_url` may add settings to the link in `new_scan_url`.
These fields apply to Socket JSON. FOSSA reports stay the same.

#### Alert links in Socket JSON

Open `package_url` to see the package. It matches `url`.
Open `info_url` to learn what the alert means. If a link is missing,
its value is `null`.

The `action` field shows what your policy says to do, such as `error`,
`warn`, `monitor`, or `ignore`. It is `null` if the API sends no action.
This field does not change which alerts you see or the exit code.

#### Package changes in Socket JSON

Check `new_packages`, `updated_packages`, `removed_packages`, and
`replaced_packages` for changes to direct dependencies. The list tells you
what changed. Full scans and skipped runs leave all four lists empty.

Each row shows the package, its source, and its scores. For example,
`purl` may be `@scope/package@1.2.3`. Missing scores use `{}`.
Updates and swaps do not pair old and new versions.

#### Security Configuration
| Parameter                | Required | Default | Description                   |
|:-------------------------|:---------|:--------|:------------------------------|
| `--allow-unverified`       | False    | False   | Allow unverified packages     |
| `--disable-security-issue` | False    | False   | Disable security issue checks |

#### Reachability Analysis
| Parameter                        | Required | Default | Description                                                                                                                |
|:---------------------------------|:---------|:--------|:---------------------------------------------------------------------------------------------------------------------------|
| `--reach`                          | False    | False   | Enable reachability analysis to identify which vulnerable functions are actually called by your code. Creates a full application reachability scan (`scan_type=socket_tier1`). |
| `--reach-version`                  | False    | 15.16.8 | Version of the Coana CLI to use. Defaults to the pinned version that ships with this CLI release, so the engine only changes when you upgrade the Socket CLI. Pass `latest` to always use the newest published version (opt-in auto-update), or an explicit version (e.g. `1.2.3`) to pin it. |
| `--reach-analysis-timeout`         | False    | 10m     | Timeout for each reachability analysis run, e.g. `90s`, `10m` or `1h`. Omitted by default, so coana applies its own default (`10m`). Alias: `--reach-timeout` |
| `--reach-analysis-memory-limit`    | False    | 8GB     | Memory limit for each reachability analysis run, e.g. `512MB` or `8GB`. Omitted by default, so coana applies its own default (`8GB`). Alias: `--reach-memory-limit` |
| `--reach-concurrency`              | False    | 1       | Control parallel analysis execution (must be >= 1). Omitted by default, so coana applies its own default.                  |
| `--reach-incomplete-analysis-as-error` | False | False | If analysis stops early, for example at the timeout or memory limit, report an analysis error for each vulnerability for which it has yet to find a reachable path. Analysis errors halt reachability by default. Requires Coana 15.15.10 or later. |
| `--reach-continue-on-analysis-errors` | False | False | Continue with precomputed reachability results when analysis errors occur. This includes errors reported by `--reach-incomplete-analysis-as-error`. |
| `--reach-additional-params`        | False    |         | Pass custom parameters to the coana CLI tool                                                                               |
| `--reach-ecosystems`               | False    |         | Comma-separated list of ecosystems to analyze (e.g., "npm,pypi"). If not specified, all supported ecosystems are analyzed  |
| `--reach-min-severity`             | False    | info    | Minimum severity of vulnerabilities to analyze (info, low, moderate, high, critical). Omitted by default, so coana analyzes all severities — equivalent to `info`, the lowest. |
| `--reach-skip-cache`               | False    | False   | Skip cache and force fresh reachability analysis                                                                           |
| `--reach-disable-analytics`        | False    | False   | Disable analytics collection during reachability analysis                                                                  |
| `--reach-detailed-analysis-log-file` | False  | False   | Write a detailed analysis log file; its path is printed to stdout                                                          |
| `--reach-use-only-pregenerated-sboms` | False | False   | Build the scan only from pre-generated CycloneDX (CDX) and SPDX files in your project (requires --reach)                    |
| `--reach-debug`                    | False    | False   | Enable coana debug output (`--debug`) for the analysis, independent of the global `--enable-debug`                         |
| `--reach-disable-external-tool-checks` | False | False | Disable coana's external tool availability checks (passes `--disable-external-tool-checks`)                              |
| `--reach-disable-dependency-downloads` | False | False | Only analyze dependencies that are already installed (e.g. in `.venv`, `vendor/` or the module cache); missing ones count as install failures (passes `--disable-dependency-downloads`) |
| `--reach-output-file`              | False    | .socket.facts.json | Path where reachability analysis results should be saved                                                        |
| `--reach-exclude-paths`            | False    |         | **[DEPRECATED — use `--exclude-paths`]** Comma-separated paths to exclude from reachability analysis. Still honored (unioned with `--exclude-paths`) but will be hidden in a future release |
| `--only-facts-file`                | False    | False   | Submit only the .socket.facts.json file when creating the full scan (requires --reach)                                     |

**Reachability Analysis Requirements:**

The Python CLI verifies the following **up front** (before invoking the analysis engine). Missing requirements use the infrastructure-error code (`3` by default), subject to `--exit-code-on-api-error` and `--disable-blocking`:
- `node` - Required to run the analysis engine (the Coana CLI). The engine needs Node.js 22.13 or later.
- `uv` - Required by the analysis engine
- An **Enterprise** Socket organization plan (any `enterprise*` plan, including Enterprise trials)

Separately, the analysis engine (coana) needs the **per-ecosystem build toolchain** for whatever languages your project uses — e.g. a compatible Python interpreter (3.11+, or PyPy) for Python, a JDK for Java/Kotlin/Scala, .NET 6+ for C#, the matching Go toolchain for Go, etc. These are validated by the engine **at analysis time** (the CLI does not pre-check them) and that validation can be skipped with `--reach-disable-external-tool-checks`.

**Reachability network access:**

`--reach` downloads the analysis engine on first use and installs your project's dependencies to analyze them. On a restricted network, allow:

| Host | Used for | If blocked |
|---|---|---|
| `api.socket.dev` | Socket API calls, and a signed URL for the engine download | The CLI fails |
| `storage.googleapis.com` | Downloading the engine and its analyzers (about 120 MB) | The CLI reports an infrastructure error (`3` by default, subject to the exit-code flags): `Failed to run reachability analysis: HTTPSConnectionPool(host='storage.googleapis.com', ...)` |
| The package registry of each scanned ecosystem, for example `registry.npmjs.org` | Installing your project's dependencies for analysis | The scan still completes, but the affected vulnerabilities are reported as `INSTALL ERROR` with no reachability result |

The engine comes from Socket, not npm, so an npm mirror or registry proxy does not cover the engine download. The registry row does not apply when your dependencies are already installed in the target path, for example a `node_modules` directory from an earlier `npm ci`. The engine is cached as described below; with a warm cache, `storage.googleapis.com` is not contacted.

Behind an HTTP(S) proxy, set `HTTPS_PROXY`. The CLI, the engine download and the engine itself all send their requests through it.

**Reachability analysis types:**

Socket's reachability analysis comes in three forms, referred to by their full names rather than the older "Tier" numbering:

- **Full application reachability** (formerly *Tier 1*) — the full-application analysis enabled by `--reach`.
- **Precomputed reachability** (formerly *Tier 2*).
- **Dependency reachability** (formerly *Tier 3*).

## Config file support

Values are validated after CLI overrides and before scan setup. Boolean options
use native JSON/TOML booleans; integer options use integers, with `timeout` greater
than zero. `files` accepts an array of nonempty file paths, or its JSON string
representation. Invalid values and unreadable config files exit `2`, including
with `--disable-blocking`. Runtime exit policy uses the configuration loaded at
startup; changing or removing the file during a run does not change its exit code.

Use `--config <path>` to load defaults from a `.toml` or `.json` file.
CLI arguments always take precedence over config file values.

Example `socketcli.toml`:

```toml
[socketcli]
repo = "example-repo"
reach = true
sarif_scope = "full"
sarif_grouping = "alert"
sarif_reachability = "reachable"
sarif_file = "reachable.sarif"
```

Equivalent `socketcli.json`:

```json
{
  "socketcli": {
    "repo": "example-repo",
    "reach": true,
    "sarif_scope": "full",
    "sarif_grouping": "alert",
    "sarif_reachability": "reachable",
    "sarif_file": "reachable.sarif"
  }
}
```

Sample config files:
- [`../examples/config/sarif-dashboard-parity.toml`](../examples/config/sarif-dashboard-parity.toml)
- [`../examples/config/sarif-dashboard-parity.json`](../examples/config/sarif-dashboard-parity.json)
- [`../examples/config/sarif-instance-detail.toml`](../examples/config/sarif-instance-detail.toml)
- [`../examples/config/sarif-instance-detail.json`](../examples/config/sarif-instance-detail.json)
- [`../examples/config/sarif-diff-ci-cd.toml`](../examples/config/sarif-diff-ci-cd.toml)
- [`../examples/config/sarif-diff-ci-cd.json`](../examples/config/sarif-diff-ci-cd.json)

### CI/CD usage tips

For CI-specific examples and guidance, see [`ci-cd.md`](ci-cd.md).
Exit statuses and flag precedence are listed in [Exit codes](../README.md#exit-codes),
with pipeline examples in [Exit codes in CI](ci-cd.md#exit-codes-in-ci).

The CLI runs a pinned version of the Coana CLI, the analysis engine; it does **not** auto-update the engine. It downloads the engine from the Socket API on first use and keeps it in `$XDG_CACHE_HOME/socket/coana/v1` (`~/.cache/socket/coana/v1` when `XDG_CACHE_HOME` is unset). Pass `--reach-version latest` to opt into the newest published version. Use `--reach` to enable reachability analysis during a full scan, or add `--only-facts-file` (with `--reach`) to submit only the reachability facts file (`.socket.facts.json`) when creating the full scan.

#### Advanced Configuration
| Parameter                | Required | Default | Description                                                           |
|:-------------------------|:---------|:--------|:----------------------------------------------------------------------|
| `--ignore-commit-files`    | False    | False   | Skip the changed-file check for comparisons eligible under the SCM event rules. |
| `--exit-code-on-api-error` | False    | 3       | Remap infrastructure failures, including missing tokens, setup failures, incomplete scan data and unexpected runtime errors. Findings (`1`), usage errors (`2`) and Ctrl+C (`130`) are unaffected. `--disable-blocking` takes precedence. |
| `--disable-blocking`       | False    | False   | Non-blocking CI mode: the CLI exits **0** even when blocking alerts are present (including with `--strict-blocking`). Also exits 0 on infrastructure errors (missing API or SCM token, Socket API failures, uncaught runtime errors) and interrupts, so the job is treated as successful while findings and errors are still logged. Invalid flags still exit **2**. Takes precedence over `--strict-blocking`. |
| `--disable-ignore`         | False    | False   | Disable support for `@SocketSecurity ignore` commands in PR comments. When set, alerts cannot be suppressed via comments and ignore instructions are hidden from comment output. See [Who can ignore an alert](#who-can-ignore-an-alert). |
| `--ignore-authorization`   | False    | enforce | Who may suppress alerts with `@SocketSecurity ignore`. `enforce` requires write access and honors the command with a warning when the provider cannot report it; `strict` rejects it in that case; `off` honors any commenter. See [Who can ignore an alert](#who-can-ignore-an-alert). |
| `--strict-blocking`        | False    | False   | Fail on new and existing Block findings, including on changes that touch no manifest. See [Strict Blocking Mode](#strict-blocking-mode). |
| `--enable-diff`            | False    | False   | Enable diff mode even when using `--integration api` (forces diff mode without SCM integration) |
| `--scm`                    | False    | api     | Source control management type                                        |
| `--timeout`                | False    | 1200    | Positive integer timeout in seconds for each API request. This is not a total CLI runtime limit and does not limit local discovery, Git, or reachability analysis. |

#### Plugins

The Python CLI currently supports the following plugins:

- Jira
- Slack

##### Jira

| Environment Variable    | Required | Default | Description                        |
|:------------------------|:---------|:--------|:-----------------------------------|
| `SOCKET_JIRA_ENABLED`     | False    | false   | Enables/Disables the Jira Plugin   |
| `SOCKET_JIRA_CONFIG_JSON` | True     | None    | Required if the Plugin is enabled. |

Example `SOCKET_JIRA_CONFIG_JSON` value

````json
{"url": "https://REPLACE_ME.atlassian.net", "email": "example@example.com", "api_token": "REPLACE_ME", "project": "REPLACE_ME" }
````

##### Slack

| Environment Variable     | Required | Default | Description                        |
|:-------------------------|:---------|:--------|:-----------------------------------|
| `SOCKET_SLACK_CONFIG_JSON` | False    | None    | Slack configuration (enables plugin when set). Supports webhook or bot mode. Alternatively, use `--slack-webhook` for simple webhook mode. |
| `SOCKET_SLACK_BOT_TOKEN`   | False    | None    | Slack Bot User OAuth Token (starts with `xoxb-`). Required when using bot mode. |

**Slack supports two modes:**

1. **Webhook Mode** (default): Posts to incoming webhooks
2. **Bot Mode**: Posts via Slack API with bot token authentication

###### Webhook Mode Examples

Simple webhook:

````json
{"url": "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"}
````

Multiple webhooks with advanced filtering:

````json
{
  "mode": "webhook",
  "url": [
    {
      "name": "prod_alerts",
      "url": "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
    },
    {
      "name": "critical_only",
      "url": "https://hooks.slack.com/services/YOUR/OTHER/WEBHOOK/URL"
    }
  ],
  "url_configs": {
    "prod_alerts": {
      "reachability_alerts_only": true,
      "severities": ["high", "critical"]
    },
    "critical_only": {
      "severities": ["critical"]
    }
  }
}
````

###### Bot Mode Examples

**Setting up a Slack Bot:**
1. Go to https://api.slack.com/apps and create a new app
2. Under "OAuth & Permissions", add the `chat:write` bot scope
3. Install the app to your workspace and copy the "Bot User OAuth Token"
4. Invite the bot to your channels: `/invite @YourBotName`

Basic bot configuration:

````json
{
  "mode": "bot",
  "bot_configs": [
    {
      "name": "security_alerts",
      "channels": ["security-alerts", "dev-team"]
    }
  ]
}
````

Bot with filtering (reachability-only alerts):

````json
{
  "mode": "bot",
  "bot_configs": [
    {
      "name": "critical_reachable",
      "channels": ["security-critical"],
      "severities": ["critical", "high"],
      "reachability_alerts_only": true
    },
    {
      "name": "all_alerts",
      "channels": ["security-all"],
      "repos": ["myorg/backend", "myorg/frontend"]
    }
  ]
}
````

Set the bot token:
```bash
export SOCKET_SLACK_BOT_TOKEN="xoxb-your-bot-token-here"
```

**Configuration Options:**

Webhook mode (`url_configs`):
- `reachability_alerts_only` (boolean, default: false): When `--reach` is enabled, only send reachable vulnerabilities from the selected diff alert set (uses reachability facts when available; otherwise falls back to blocking-status behavior)
- `repos` (array): Only send alerts for specific repositories, matched against the `--repo` slug without the owner (e.g., `["my-repo1", "my-repo2"]`)
- `alert_types` (array): Only send specific alert types (e.g., `["malware", "typosquat"]`)
- `severities` (array): Only send alerts with specific severities (e.g., `["high", "critical"]`)

Bot mode (`bot_configs` array items):
- `name` (string, required): Friendly name for this configuration
- `channels` (array, required): Channel names (without #) where alerts will be posted
- `severities` (array, optional): Only send alerts with specific severities (e.g., `["high", "critical"]`)
- `repos` (array, optional): Only send alerts for specific repositories
- `alert_types` (array, optional): Only send specific alert types
- `reachability_alerts_only` (boolean, default: false): Only send reachable vulnerabilities when using `--reach`

## Strict Blocking Mode

In a scan comparison, `--strict-blocking` fails the build on new and existing findings with a **Block** action.

### Standard vs Strict Blocking Behavior

- **Default** fails on findings introduced by the change that have a **Block** action.
- **Strict blocking** also checks unchanged dependencies and findings that persist after a version change. For example, if an upgrade leaves a blocking advisory unresolved, the run still fails and the advisory appears under **Existing alerts** at the new version.

### Usage Examples

**Basic strict blocking:**
```bash
socketcli --target-path ./my-project --strict-blocking
```

**In GitHub Actions:**
```bash
socketcli --target-path $GITHUB_WORKSPACE --scm github --pr-number $PR_NUMBER --strict-blocking
```

**In Buildkite:**
```bash
socketcli --target-path ${BUILDKITE_BUILD_CHECKOUT_PATH:-.} --scm api --pr-number ${BUILDKITE_PULL_REQUEST:-0} --strict-blocking
```

**In GitLab CI:**
```bash
socketcli --target-path $CI_PROJECT_DIR --scm gitlab --pr-number ${CI_MERGE_REQUEST_IID:-0} --strict-blocking
```

### Output Differences

**Standard scan output:**
```
Security issues detected by Socket Security:
  - NEW blocking issues: 2
  - NEW warning issues: 1
```

**Strict blocking scan output:**
```
Security issues detected by Socket Security:
  - NEW blocking issues: 2
  - NEW warning issues: 1
  - EXISTING blocking issues: 5 (causing failure due to --strict-blocking)
  - EXISTING warning issues: 3
```

### Use Cases

1. **Zero-Tolerance Security Policy**: Enforce that no security violations exist in your codebase at any time
2. **Gradual Security Improvement**: Use alongside standard scans to monitor existing violations while blocking new ones
3. **Protected Branch Enforcement**: Require all violations to be resolved before merging to main/production
4. **Security Audits**: Scheduled scans that fail if any violations accumulate

### Important Notes

- **Scan scope**. Strict mode compares the configured scan scope even when no supported manifest changed. Scan options such as `--sub-path` and `--reach-use-only-pregenerated-sboms` still control what the CLI submits. With `--scm`, GitHub and GitLab branch pipelines without PR/MR context perform non-blocking full scans. See [Scan type by pipeline](ci-cd.md#scan-type-by-pipeline).
- **With `--reach`**. With no explicit baseline, the CLI looks for a default-branch head scan with reachability enabled. If none exists, the CLI compares against an empty baseline and classifies all findings as new. Scan the default branch with `--reach` too.
- **Policy actions**. Warn findings are reported. If the same finding has both Warn and Block actions, Block takes precedence.
- **Existing alerts come from the full scan**. The CLI fetches the current full scan when the comparison leaves out alerts on unchanged packages or when a dependency version changes. A failed fetch or a missing package in that response triggers the infrastructure-error exit code.
- **PR/MR comments**. The comment lists new alerts first, then existing alerts
  with Block findings first in the existing-alerts table. License findings are
  grouped by package, including its scope or namespace. **This package** opens
  the affected version on socket.dev. Use the generated `@SocketSecurity ignore`
  command to target the package's exact scope or namespace.
- **Comment size**. Large comments show how many new and existing alerts were
  omitted to fit GitHub's size limit and link to the full report.
  Policy checks and reports still use all findings. If you ignore every visible
  alert, the comment keeps the omission notice. Use `@SocketSecurity ignore-all`
  to clear all findings, including omitted ones.
- **Priority**: `--disable-blocking` takes precedence - if both flags are set, the build will always pass.
- **First Scan**: On the very first scan of a repository, there are no "existing" violations, so behavior is identical to standard mode.

### Flag Combinations

**Strict blocking with debugging:**
```bash
socketcli --strict-blocking --enable-debug
```

**Strict blocking with JSON output:**
```bash
socketcli --strict-blocking --enable-json > security-report.json
```

**Override for testing** (passes even with violations):
```bash
socketcli --strict-blocking --disable-blocking
```

### Migration Strategy

**Phase 1: Assessment** - Add strict scan with `allow_failure: true` in CI
**Phase 2: Remediation** - Fix or triage all violations
**Phase 3: Enforcement** - Set `allow_failure: false` to block merges

For CI/CD-oriented strict-blocking examples, see [`ci-cd.md`](ci-cd.md).

## Automatic Git Detection

The CLI now automatically detects repository information from your git environment, significantly simplifying usage in CI/CD pipelines:

### Auto-Detected Information

- **Repository name**: Extracted from git remote origin URL
- **Branch name**: Current git branch or CI environment variables
- **Commit SHA**: Latest commit hash or CI-provided commit SHA
- **Commit message**: Latest commit message
- **Committer information**: Git commit author details
- **Default branch status**: Determined from git repository and CI environment
- **Changed files**: Files modified in the current commit, or across the whole `--base-commit-sha`..HEAD range when a base commit is supplied (for differential scanning)
> **Note on merge commits**:  
> Standard merges (two parents) are supported.  
> For *octopus merges* (three or more parents), Git only reports changes relative to the first parent. This can lead to incomplete or empty file lists if changes only exist relative to other parents. In these cases, differential scanning may be skipped. To ensure coverage, use `--ignore-commit-files` to compare regardless of the detected changes, or specify files explicitly with `--files`.
### Default Branch Detection

`--default-branch` always marks the scan as the repository's default branch. `--no-default-branch` never does, and the scan does not update a branch head. The two flags are mutually exclusive, on the command line and in a `--config` file.

Without either flag, the CLI marks the scan when automatic detection finds the default branch: CI platform variables (GitHub Actions, GitLab CI, Bitbucket Pipelines and Buildkite), the `DEFAULT_BRANCH` variable with `--scm github`, or, outside CI, the local checkout. Otherwise the scan is not marked.

#### Scanning a different ref than the CI run

When `--branch` or `--commit-sha` names a different ref than the CI variables, automatic detection also checks the ref you passed. The scan is marked only when that branch is the default branch and that commit is in the checkout and reachable from the default branch. An explicit commit that is missing from the checkout disqualifies automatic detection, even when it matches the SHA reported by CI. These flags never turn detection on.

In a Git checkout, `--branch refs/heads/main` and `--branch refs/remotes/origin/main` are recorded as `main`. The shorthand `origin/main` also resolves to `main` when Git recognizes it as the remote-tracking branch. A branch literally named `origin/main` keeps its name.

The commit check is reachability, so an older commit already in the default branch's history can still qualify: for example, a release tag that was merged back into the default branch, scanned with `--commit-sha` and no `--branch`. Pass `--no-default-branch` when a scan of such a ref must not change the default branch.

With `--commit-sha`, that commit supplies the commit message (unless `--commit-message` is set) and the git fallback for the committer, when the checkout has it. `--committers` and CI actor values (`GITHUB_ACTOR`, `GITLAB_USER_LOGIN`, `BITBUCKET_STEP_TRIGGERER_UUID`) still take precedence over the commit's committer.

Example: a GitHub Actions job that runs on `develop`, the default branch, after a release and scans the release tag on `main`:

```yaml
- uses: actions/checkout@v4
  with:
    ref: v1.2.0
    fetch-depth: 0
- name: Scan the release tag
  run: socketcli --target-path . --branch main --commit-sha "$(git rev-parse HEAD)"
  env:
    SOCKET_SECURITY_API_TOKEN: ${{ secrets.SOCKET_SECURITY_API_TOKEN }}
```

`GITHUB_REF` and `GITHUB_SHA` describe `develop`, so without `--branch` and `--commit-sha` the scan would be marked as the default branch with `develop`'s commit message. With them, the scan is recorded on `main` with the tag's commit message and is not marked, because `main` is not the default branch. A job that passes only `--commit-sha` gets the reachability check alone; if the tag commit is also in `develop`'s history, that scan still qualifies, so add `--no-default-branch`.

#### Branch heads

The organization Alerts page shows each repository's branch head scans. A full scan asks to become its branch's head, and the API grants it only on the repository's default branch or a branch that matches the organization's tracked branch patterns (**Settings > Alerts > Scans**). The CLI doesn't know which branches are tracked, so it asks on every eligible run and the API decides. Full scans of untracked branches don't become heads.

- A pull request or merge request scan of a non-default branch doesn't ask, even when no PR number is available.
- A scan marked as the default branch asks on any run, including a pull request run with an explicit `--default-branch`, as in earlier releases.
- If a Git checkout lacks the commit named by `--commit-sha`, the scan only requests a head update when `--default-branch` explicitly marks it.
- `--no-default-branch` never asks. Use it for a scan of a tracked branch that shouldn't update that branch's head.

`--pending-head` is deprecated and has no effect: it is still accepted so existing pipelines keep working, but it logs a warning.

## Who can ignore an alert

`@SocketSecurity ignore <ecosystem>/<package>@<version>` and
`@SocketSecurity ignore-all` suppress security findings, so the CLI honors them
only from a commenter with write access to the repository. A command from anyone
else is skipped, logged with the author's name, and the alerts it named stay
reported. `--disable-ignore` turns the feature off entirely.

On an organization that uses the new Socket Policies, the policy decides what an
honored command removes. See [Alert Ignoring via PR/MR Comments](#alert-ignoring-via-prmr-comments).

| Provider | How access is determined | If it cannot be determined |
|:---------|:-------------------------|:---------------------------|
| GitHub | Effective repository permission, read once per commenter per run. Write, maintain, or admin access is honored. | The command is honored and a warning is logged. |
| GitLab | Project membership, read once per run when an ignore command is present. Developer (30) or above is honored. | The command is honored and a warning is logged. |

The GitHub check needs a token that can read repository metadata. GitLab notes
carry no permission field, so that check needs a `GITLAB_TOKEN` that can read
`GET /projects/:id/members/all`. A `CI_JOB_TOKEN` generally cannot.

`--ignore-authorization` decides what happens when access cannot be determined:

| Value | Verified write access | Access cannot be determined |
|:------|:----------------------|:----------------------------|
| `enforce` (default) | Honored | Honored, with a warning naming the author |
| `strict` | Honored | Rejected |
| `off` | Honored | Honored, no check performed |

`enforce` closes the hole wherever the provider can answer, without breaking a
pipeline whose token cannot read membership. `strict` closes it everywhere, at the
cost of failing those pipelines. `off` restores the prior behavior and should be
paired with `--disable-ignore` unless you specifically need comment-driven ignores
from unverified authors.

## GitLab Token Configuration

GitLab token/auth behavior and CI examples are documented in [`ci-cd.md`](ci-cd.md).

## File Selection Behavior

The CLI determines which files to scan based on the following logic:

1. **Git Commit Files (Default)**: The CLI automatically checks which files changed. In a recognized CI pull request or merge request, and whenever `--base-commit-sha` is supplied, that is every file changed across the range; otherwise it is the current commit alone. If any of them match supported manifest patterns (like package.json, requirements.txt, etc.), a comparison is run.

2. **`--files` Parameter Override**: When specified, this parameter takes precedence over git commit detection. It accepts a JSON array of file paths to check for manifest files.

3. **`--ignore-commit-files` Flag**: Skip the changed-file check for comparisons, subject to the SCM event type.

4. **Automatic Fallback**: When the changed-file check finds no supported manifest, the CLI normally runs a full scan. Strict mode compares scans so it can evaluate existing findings. See [Scan type by pipeline](ci-cd.md#scan-type-by-pipeline) for SCM event rules.

The changed-file list and `--files` select the scan type. Manifest discovery
uses the configured scan scope, including any `--sub-path` restrictions.

### Scanning Modes

- **Differential Mode**: When manifest files are detected in changes, performs a diff scan with PR/MR comment integration
- **Full Scan**: Reports findings to the Dashboard. SCM branch pipelines without PR/MR context use this mode.
- **Force Mode**: With `--ignore-commit-files`, compares regardless of which files changed on pipelines eligible for comparison.
- **Forced Diff Mode**: With `--enable-diff`, forces differential mode even when using `--integration api` (without SCM integration)

### Examples

- **Commit with manifest file**: If your commit includes changes to `package.json`, a differential scan will be triggered automatically with PR comment integration.
- **Code-only commit**: The CLI runs a full scan by default. `--strict-blocking` selects a comparison on pipelines eligible for comparison.
- **Using `--files`**: If you specify `--files '["package.json"]'`, the CLI will check if this file exists and is a manifest file before determining scan type.
- **Using `--ignore-commit-files`**: Compare the configured scan scope regardless of which files changed when the pipeline supports comparison.
- **Using `--enable-diff`**: Forces diff mode without SCM integration - useful when you want differential scanning but are using `--integration api`. For example: `socketcli --integration api --enable-diff --target-path /path/to/repo`
- **Auto-detection**: Most CI/CD scenarios now work with just `socketcli --target-path /path/to/repo --scm github --pr-number $PR_NUM`

## Troubleshooting

Troubleshooting and debugging workflows are documented in [`troubleshooting.md`](troubleshooting.md).

## GitLab Security Dashboard Integration

Socket CLI can generate reports compatible with GitLab's Security Dashboard, allowing vulnerability information to be displayed directly in merge requests and security dashboards. This feature complements the existing [Socket GitLab integration](https://docs.socket.dev/docs/gitlab) by providing standardized dependency scanning reports.

### Generating GitLab Security Reports

To generate a GitLab-compatible security report:

```bash
socketcli --enable-gitlab-security --repo my-repo
```

This creates a `gl-dependency-scanning-report.json` file following GitLab's Dependency Scanning report schema.

### GitLab CI/CD Integration

Add Socket Security scanning to your GitLab CI pipeline to generate Security Dashboard reports:

```yaml
# .gitlab-ci.yml
socket_security_scan:
  stage: security
  image: python:3.11
  before_script:
    - pip install socketsecurity
  script:
    - socketcli
        --api-token $SOCKET_API_TOKEN
        --repo $CI_PROJECT_NAME
        --branch $CI_COMMIT_REF_NAME
        --commit-sha $CI_COMMIT_SHA
        --enable-gitlab-security
  artifacts:
    reports:
      dependency_scanning: gl-dependency-scanning-report.json
    paths:
      - gl-dependency-scanning-report.json
    expire_in: 1 week
  only:
    - merge_requests
    - main
```

**Note**: This Security Dashboard integration can be used alongside the [Socket GitLab App](https://docs.socket.dev/docs/gitlab) for comprehensive protection:
- **Socket GitLab App**: Real-time PR comments, policy enforcement, and blocking
- **Security Dashboard**: Centralized vulnerability tracking and reporting in GitLab's native interface

### Custom Output Path

Specify a custom output path for the GitLab security report:

```bash
socketcli --enable-gitlab-security --gitlab-security-file custom-path.json
```

### Multiple Output Formats

GitLab security reports can be generated alongside other output formats:

```bash
socketcli --enable-json --enable-gitlab-security --sarif-file results.sarif
```

This command will:
- Output JSON format to console
- Save GitLab Security Dashboard report to `gl-dependency-scanning-report.json`
- Save SARIF report to `results.sarif`

### Security Dashboard Features

The GitLab Security Dashboard will display:
- **Vulnerability Severity**: Critical, High, Medium, Low levels
- **Affected Packages**: Package name, version, and ecosystem
- **CVE Identifiers**: Direct links to CVE databases when available
- **Dependency Chains**: Distinction between direct and transitive dependencies
- **Remediation Suggestions**: Fix recommendations from Socket Security
- **Alert Categories**: Supply chain risks, malware, vulnerabilities, and more

### Alert Filtering

The GitLab report includes **actionable security alerts** based on your Socket policy configuration:

**Included Alerts** ✅:
- **Error-level alerts** (`error: true`) - Security policy violations that block merges
- **Warning-level alerts** (`warn: true`) - Important security concerns requiring attention

**Excluded Alerts** ❌:
- **Ignored alerts** (`ignore: true`) - Alerts explicitly ignored in your policy
- **Monitor-only alerts** (`monitor: true` without error/warn) - Tracked but not actionable

**Socket Alert Types Detected**:
- Supply chain risks (malware, typosquatting, suspicious behavior)
- Security vulnerabilities (CVEs, unsafe code patterns)
- Risky permissions (network access, filesystem access, shell access)
- License policy violations

All alert types are included in the GitLab report if they're marked as `error` or `warn` by your Socket Security policy, ensuring the Security Dashboard shows only actionable findings.

### Alert Population: GitLab vs JSON/SARIF

The GitLab Security Dashboard report and the JSON/SARIF diff outputs use different alert selection strategies, reflecting their distinct purposes:

| Output Format | Default Alerts | With `--strict-blocking` |
|:---|:---|:---|
| `--enable-gitlab-security` | New alerts and existing alerts on unchanged dependencies | Also includes findings that persist after a version change |
| `--enable-json` | New alerts only | New + existing alerts |
| `--enable-sarif` (diff scope) | New alerts only | New + existing alerts |

Enable `--strict-blocking` to include existing findings in JSON and diff-scope SARIF. Scan-based SARIF includes the advisory ID in the rule ID when available, so separate advisories on the same package and manifest remain distinguishable.

### Alert Ignoring via PR/MR Comments

In SCM diff mode (`--scm github` or `--scm gitlab`), an authorized
`@SocketSecurity ignore <ecosystem>/<package>@<version>` or
`@SocketSecurity ignore-all` comment removes matching new alerts from the CLI's
reports, including the GitLab report. With `--strict-blocking`, it also removes
matching existing alerts from blocking checks and reports. Without strict blocking,
the GitLab report still includes existing findings.

On an organization that uses the new Socket Policies, the command removes only the
alerts the organization's policy lets an ignore pass. An alert the policy keeps at
Block still fails the run and stays in the reports. One the policy lowers to Warn
is reported as Warn, and one it lowers to Monitor drops out of the reports like
any Monitor alert. When an ignore would leave an alert unchanged, its row in the
pull or merge request comment shows no ignore command. For what a
comment-triggered GitLab run does with the commit status, see the
[CI/CD guide](ci-cd.md#gitlab-ci).

`--disable-ignore` disables these commands. See [Who can ignore an alert](#who-can-ignore-an-alert)
for authorization rules. To suppress a finding across future PRs, update its policy
or triage state in Socket's dashboard.

### Report Schema

Socket CLI generates reports compliant with [GitLab Dependency Scanning schema version 15.0.0](https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/blob/v15.0.0/dist/dependency-scanning-report-format.json). The reports include:

- **Scan metadata**: Analyzer and scanner information with ISO 8601 timestamps
- **Vulnerabilities**: Detailed vulnerability data with:
  - Unique deterministic UUIDs for tracking
  - Package location and dependency information
  - Severity levels mapped from Socket's analysis
  - Socket-specific alert types and CVE identifiers
  - Links to Socket.dev for detailed analysis
- **Dependency files**: Manifest files and their dependencies discovered during the scan

**Schema compatibility:** The v15.0.0 schema is supported across all GitLab versions 12.0+ (both self-hosted and cloud). The report includes the `dependency_files` field, which is required by v15.0.0 and accepted as an optional extra by newer schema versions, ensuring maximum compatibility across GitLab instances.

Finding IDs distinguish the ecosystem, full package coordinate and advisory, so
different namespaces or CVEs remain separate findings. Upgrading to 2.13.0 changes
existing finding IDs once; GitLab may show them as newly detected on the first report.

### Performance Notes

When `--enable-gitlab-security` (or `--enable-json` / `--enable-sarif`) is used with a full scan (non-diff mode), the CLI fetches package and alert data from the scan results to populate the report. This adds time proportional to the number of packages in the scan. Without these output flags, no additional data is fetched and scan performance is unchanged.

### Requirements

- **GitLab Version**: GitLab 12.0 or later (for Security Dashboard support)
- **Socket API Token**: Set via `SOCKET_SECURITY_API_TOKEN` environment variable or `--api-token` parameter (see [Authentication](#authentication) for the other accepted variable names)
- **CI/CD Artifacts**: Reports must be uploaded as `dependency_scanning` artifacts

### Troubleshooting

**Report not appearing in Security Dashboard:**
- Verify the artifact is correctly configured in `.gitlab-ci.yml`
- Check that the job succeeded and artifacts were uploaded
- Ensure the report file follows the correct schema format

**Empty vulnerabilities array:**
- The GitLab report includes both new and existing alerts, so repeated scans of the same repo should still populate the report as long as Socket detects actionable issues
- If the report is empty, verify the Socket dashboard shows alerts for the scanned packages -- an empty report means no error/warn-level alerts exist
- For full scans (non-diff mode), ensure you are using `--enable-gitlab-security` so alert data is fetched
- Check Socket.dev dashboard for full analysis details

## Development

Developer setup, workflows, and contributor notes are documented in [`development.md`](development.md).
