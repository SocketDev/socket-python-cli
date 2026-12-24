# Changelog

## 2.17.0

### Added

- JSON reports show scan IDs, links, and package changes. Each alert can
  also include links and the action set by your policy.

### Fixed

- A diff now links to the comparison. A full scan links to its own report.
  Clean scans show the link after `No issues found`.
- Reports keep npm scopes and Maven groups so you can tell packages apart.

## 2.16.11

### Changed

- Update the pinned reachability engine (Coana CLI) to `15.16.8`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.
- Update the Socket Python SDK to `3.8.0`.

### Fixed

- Repository lookup and creation honor `--workspace`, including the lookup
  used to select a comparison's baseline scan.
- Startup debug output lists only approved operational settings, omitting
  credentials, identities, commit messages, local paths, and plugin configuration.
  Debug mode is enabled before configuration is logged, and the public
  ignore-command authorization policy remains visible for diagnosis.
- Integration diagnostics mask credential fields and URL paths, including
  malformed URLs and Slack webhook lists. Slack configuration environment
  contents are reported only as set or unset.
- Alert timestamps retain their original characters when the optional timezone
  suffix is removed.
- Slack, Teams, Jira, webhook, and GitLab requests use a 30-second timeout so
  unresponsive integrations cannot hold a scan open indefinitely.
- Jira request failures preserve report file generation and the scan's exit code.
- Manifest upload validation also runs under `python -O`.
- Configuration warnings and errors use the CLI's configured logger. Duplicate
  SBOM diagnostics use debug logging, keeping stdout available for reports.

## 2.16.10

### Changed: bump pinned Coana CLI to 15.16.6

- Bumped the pinned reachability engine (the Coana CLI) from `15.16.5` to
  `15.16.6`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.16.9

### Changed: bump pinned Coana CLI to 15.16.5

- Bumped the pinned reachability engine (the Coana CLI) from `15.16.2` to
  `15.16.5`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.16.8

### Changed: `@SocketSecurity ignore` follows the organization's Policies

- On an organization that uses the new Socket Policies, an
  `@SocketSecurity ignore` or `@SocketSecurity ignore-all` comment removes only
  the alerts the organization's policy lets an ignore pass. An alert the policy
  keeps at Block still fails the run; one it lowers to Warn is reported as Warn.
  This applies to new alerts and, with `--strict-blocking`, existing ones.
- Pull and merge request comments omit the ignore command for alerts that
  would stay unchanged. The next scan refreshes rows the policy keeps.
- An effective ignore gets a +1 reaction. A Block lowered to Warn counts
  as ignored.
- On GitLab, `--enable-commit-status` reports the scan job's verdict. Rerun
  the merge request pipeline to refresh the status after an ignore.
- Requires `socketdev` 3.7.0.

## 2.16.7

### Changed: bump pinned Coana CLI to 15.16.2

- Bumped the pinned reachability engine (the Coana CLI) from `15.16.0` to
  `15.16.2`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.16.6

### Changed: bump pinned Coana CLI to 15.16.0

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.15` to
  `15.16.0`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.16.5

### Changed: bump pinned Coana CLI to 15.15.15

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.14` to
  `15.15.15`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.16.3

### Changed: bump pinned Coana CLI to 15.15.14

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.13` to
  `15.15.14`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.16.2

### Changed: bump pinned Coana CLI to 15.15.13

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.12` to
  `15.15.13`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.16.1

### Added

- With `--reach-incomplete-analysis-as-error`, reachability analysis reports an analysis
  error if it stops early before finding a path to a vulnerability. Pair it with
  `--reach-continue-on-analysis-errors` to fall back to precomputed results.

## 2.16.0

### Added

- Use `--no-default-branch` to prevent a scan from changing the repository's
  default branch or updating a branch head. It is mutually exclusive with
  `--default-branch`.

### Changed

- Full scans of tracked branches can update branch heads, so findings from
  those branches can appear on the organization Alerts page after upgrade.
  Use `--no-default-branch` to opt a scan out.
- PR and MR security comments link available GHSA and CVE IDs to their public
  advisory pages.

### Fixed

- Automatic default-branch detection checks explicit scan refs against the
  default branch, including qualified branch refs such as `refs/heads/main`.
  An explicit commit must be available in the checkout for automatic promotion.
  The selected commit supplies the commit message and Git committer fallback
  when available. CI actor settings retain precedence.

## 2.15.10

### Added

- Set `SOCKET_COANA_MIRROR_URL` to download the reachability engine through a
  mirror of `storage.googleapis.com/socket-coana-cli`.

### Changed: update the Docker image's PyPy to 8.1.1

- The amd64 Docker image now ships PyPy `8.1.1` (Python 3.12), up from PyPy
  `8.0.1`.

### Changed: bump pinned Coana CLI to 15.15.12

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.11` to
  `15.15.12`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.9

### Changed: bump pinned Coana CLI to 15.15.11

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.10` to
  `15.15.11`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.8

### Changed: bump pinned Coana CLI to 15.15.10

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.9` to
  `15.15.10`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.7

### Changed: bump pinned Coana CLI to 15.15.9

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.8` to
  `15.15.9`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.6

### Changed: bump pinned Coana CLI to 15.15.8

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.7` to
  `15.15.8`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.5

### Changed: bump pinned Coana CLI to 15.15.7

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.6` to
  `15.15.7`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.4

### Changed: bump pinned Coana CLI to 15.15.6

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.5` to
  `15.15.6`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.3

### Changed: bump pinned Coana CLI to 15.15.5

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.4` to
  `15.15.5`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.2

### Changed: bump pinned Coana CLI to 15.15.4

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.3` to
  `15.15.4`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.1

### Changed: bump pinned Coana CLI to 15.15.3

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.2` to
  `15.15.3`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.15.0

### Upgrade notes

- `--reach-enable-analysis-splitting` is deprecated and no longer has an
  effect. With it, a reachability analysis that failed or timed out was
  retried in smaller batches. Jobs that pass it now run one analysis, as jobs
  without it already did, so their results can differ. The flag still parses,
  so existing CI commands keep working. Remove it when convenient.

### Changed

- Reachability always passes `--disable-analysis-splitting` to the Coana CLI,
  including for a Coana version picked with `--reach-version`.

## 2.14.0

### Upgrade notes

- Without a GitHub or GitLab SCM adapter, `--strict-blocking` now compares scans
  even when no manifest changed. This includes default-branch pushes and scans of
  non-git paths. These runs can now fail on Block findings or comparison errors
  and need the [API token scopes for comparison runs](docs/troubleshooting.md#api-token-permissions).
- If you use the GitHub Actions example, replace the combined workflow with the
  [PR workflow](workflows/github-actions.yml) and require its `socket-security`
  check. Install the [push workflow](workflows/github-actions-push.yml) in the
  same change: the PR workflow doesn't run on pushes, so without it the
  default-branch baseline stops updating and PR comparisons run against an old
  scan. Install the
  [ignore-command workflow](workflows/github-actions-comments.yml) if you use PR
  ignore commands.

### Changed

- Updated the Socket Python SDK (`socketdev`) to 3.6.4. This can increase
  advisory counts in full-scan JSON, SARIF, and GitLab security reports, and
  in the existing findings shown in GitLab security and FOSSA diff reports.
- Skipped GitHub events and GitLab pipeline sources now warn that no scan ran.

### Fixed

- `--strict-blocking` counts distinct advisories on unchanged dependencies and
  lists findings that persist after a version change in the Existing alerts
  table. When a finding has both Warn and Block actions, Block takes precedence.
- SARIF reports use advisory IDs to distinguish findings on the same package
  and manifest.
- Comparisons with missing or invalid package lists fail with exit `3` by
  default. `--exit-code-on-api-error` can remap the code, and
  `--disable-blocking` takes precedence.
- `--strict-blocking` checks existing Block findings on code-only changes.
  GitHub and GitLab pull request comments show those findings under Existing
  alerts.
- With `--scm github`, reopened pull requests and pull requests marked ready for
  review run the PR scan.
- GitHub pull request comment runs exit `0` and leave the Socket security
  comment unchanged when there are no Socket ignore commands to process.
- Under `--strict-blocking --disable-blocking`, the PR/MR comment and console
  summary no longer say that existing Block alerts fail the run.
- The "This package" link in GitHub and GitLab security comments opens the
  affected package version on socket.dev. License findings for different
  namespaces appear in separate rows, and generated ignore commands identify
  the package by its scope or namespace.
- Large PR/MR security comments fit within GitHub's size limit and show how many
  new or existing findings were omitted. Policy checks and reports use all findings.

### Documentation

- The [CI guide](docs/ci-cd.md#required-github-checks) describes GitHub required
  checks and the GitHub Actions workflow migration.
- The README's upgrade notes for 2.13 and 2.14 are combined into one short
  [section](README.md#upgrading-from-212-or-earlier).
- Clarified that `--include-module-folders` discovers dependency manifests.
  Added a guide to scanning packages installed outside the lockfile with a
  CycloneDX SBOM.

## 2.13.2

### Added

- Security and license alerts on a transitive dependency now name the direct
  dependency that introduced it, under the manifest link. Up to five are listed.

### Changed

- Manifest file links in PR comments and reports pick the source host only from
  `--scm`. The fallback that guessed GitHub, GitLab, or Bitbucket from the Socket
  diff URL never produced a link and has been removed.
- Each release now also tags `socketdev/cli:stable`, so `stable` and `latest`
  both point at the newest release. Previously `stable` moved only when someone
  promoted a release by hand. Pin `socketdev/cli:<version>` for reproducible CI
  runs.

### Fixed

- Scoped npm packages and Maven artifacts named as the introducing dependency
  keep their scope or group ID (`npm/@acme/widgets@1.2.0`, not
  `npm/widgets@1.2.0`).

## 2.13.1

### Documentation

- New [API token permissions](docs/troubleshooting.md#api-token-permissions) guide:
  the scopes `socketcli` needs, what happens without each one, and the API calls
  behind them.
- Add `diff-scans:create` and `diff-scans:list` to CI tokens. Without them, scan
  comparisons fall back to a less resilient path with only a warning.
- Documented how the baseline scan for a comparison is chosen.
- Listed all four accepted token environment variables in priority order.

### Changed: bump the Socket Python SDK to 3.6.3

- Bumped the pinned Socket Python SDK (`socketdev`) from `3.6.2` to `3.6.3`.
  The release fixes `settings.integration_events()`, which the CLI does not
  call, so CLI behavior is unchanged.

## 2.13.0

### Upgrade notes

Exit codes change in this release. Check any CI step that matches on a specific
code; see [Exit codes](README.md#exit-codes).

- Invalid flags exit `2` instead of `1`. `--disable-blocking` doesn't apply to
  them.
- Ctrl+C exits `130` instead of `2`.
- Missing tokens and other setup failures now honor `--disable-blocking` and
  `--exit-code-on-api-error`.
- `--strict-blocking` now fails on existing blocking alerts.
- Config-file booleans, integers and choices are validated before scan setup.

### Added

- Under `--strict-blocking`, PR/MR comments list existing alerts in their own
  table.

### Changed

- Incomplete scan comparisons or existing-alert results fail the run with the
  infrastructure-error code.
- GitLab security report IDs include the ecosystem, full package coordinate and
  advisory ID, so existing findings get new IDs once.

### Fixed

- `--strict-blocking`, the GitLab security report and FOSSA output include
  alerts on unchanged packages.
- `--strict-blocking` no longer lists findings on added packages twice.
- Every CVE on a package is reported, not one per severity.
- GitLab reports keep findings from different ecosystems and namespaces separate.
- PR/MR comments group existing license violations and retain warnings about
  omitted findings after individual ignores.
- Invalid file lists and unreadable config files exit with the usage-error code.
- Exit-code flags retain their startup values if the config file changes during a run.
- A token without `repo:list` is reported as a missing scope, not a missing
  repository. Only a missing repository triggers a create request.

## 2.12.2

### Changed: bump pinned Coana CLI to 15.15.2

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.1` to
  `15.15.2`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.12.1

### Changed: bump pinned Coana CLI to 15.15.1

- Bumped the pinned reachability engine (the Coana CLI) from `15.15.0` to
  `15.15.1`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.12.0

### Added

- Release images on Docker Hub now carry an SPDX SBOM attestation alongside the
  existing provenance attestation. See
  [Verify the image](docs/ci-cd.md#verify-the-image).
- New [Docker image](docs/ci-cd.md#docker-image) section in the CI/CD guide,
  covering how to cache the reachability engine between container runs and keep
  image pulls cheap in CI.

### Changed

- The Docker image is about 1 GB smaller. Rust is installed with rustup's
  minimal profile (`rustc`, `cargo`, `rust-std`), which leaves out Rust's offline
  HTML documentation, and the npm and pip download caches are no longer kept.
- Upgrading `socketdev/cli` from one release to the next now downloads only the
  layers that changed. Previously each release rebuilt every layer, so an upgrade
  downloaded nearly the whole image.
- Marking a release stable now retags the image that release published instead
  of rebuilding it, so `socketdev/cli:stable` is the same image as
  `socketdev/cli:<version>`, attestations included.

### Removed

- The Docker image no longer includes `rustfmt` or `clippy` (left out of
  rustup's minimal profile) or `strace`. Reachability analysis only needs
  `cargo`. If you rely on these tools, add them in a derived image with
  `rustup component add rustfmt clippy` or `apk add strace`.

### Fixed

- The Docker image now publishes reliably when PyPI is slow to list a new
  release. A delay could leave a release on PyPI without a matching Docker image.

### Security

- Bumped the locked `soupsieve` (pulled in by `beautifulsoup4`) from `2.9.2` to
  `4.1` on Python 3.11.5 and later, and to `2.10` on earlier 3.11 releases,
  which `soupsieve` 4 doesn't support. This fixes
  [GHSA-mmhr-3c5m-f64f](https://github.com/advisories/GHSA-mmhr-3c5m-f64f) and
  [GHSA-4j63-6c4x-wfg4](https://github.com/advisories/GHSA-4j63-6c4x-wfg4), two
  slow CSS-selector matching bugs. The CLI doesn't run CSS selectors, so it
  wasn't exposed to either.

## 2.11.14

### Changed: bump pinned Coana CLI to 15.15.0

- Bumped the pinned reachability engine (the Coana CLI) from `15.14.2` to
  `15.15.0`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.11.13

### Changed: `--repo` takes a repository slug

- `--repo` takes the repository slug without its owner (`my-repo`, not
  `my-org/my-repo`). A value containing `/` now exits `1` and names the slug to
  use. Pass the owner with `--workspace`.

### Fixed: manifest links in pull request comments

- Manifest links in GitHub, GitLab and Bitbucket comments now include the
  repository owner. When the CLI can't determine the owner, they link to the
  Socket report instead.

### Deprecated: `--pending-head`

- `--pending-head` has no effect and logs a deprecation warning. Use
  `--default-branch`.

### Docs: reachability network access

- Documented the hosts `--reach` needs: `api.socket.dev`,
  `storage.googleapis.com` for the analysis engine download, and each scanned
  ecosystem's package registry for dependency installs. Covers what fails when
  each is blocked, including dependencies reported as `INSTALL ERROR` while the
  scan still completes, and that the CLI and engine honor `HTTPS_PROXY`.

## 2.11.12

### Changed: bump pinned Coana CLI to 15.14.2

- Bumped the pinned reachability engine (the Coana CLI) from `15.14.1` to
  `15.14.2`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.11.11

### Changed: use lowercase Python CLI User-Agent

- Use `socket-python-cli/` consistently for direct API and SDK requests.

### Changed: bump the Socket Python SDK to 3.6.2

- Bumped the pinned Socket Python SDK (`socketdev`) from `3.6.1` to `3.6.2`
  to reject retired API credentials before use.

### Changed: bump pinned Coana CLI to 15.14.1

- Bumped the pinned reachability engine (the Coana CLI) from `15.14.0` to
  `15.14.1`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.11.10

Versions 2.11.7 through 2.11.9 were never published to PyPI or Docker Hub. The
GitHub releases tagged `v2.11.8` and `v2.11.9` have no packages behind them;
their changes ship here.

### Fixed: report why a new repository couldn't be created

- When a repository isn't in Socket yet and the API token can't create it, the
  CLI now logs the failure, the HTTP status, and on a 403 a hint about the
  `repo:create` scope before exiting `2`. Previously it exited `2` right after
  file discovery with nothing logged.
- After the CLI creates a missing repository, its logging is no longer silenced
  for the rest of the run.

### Changed: bump pinned Coana CLI to 15.14.0

- Bumped the pinned reachability engine (the Coana CLI) from `15.13.2` to
  `15.14.0`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.11.6

### Added: `--reach-disable-dependency-downloads`

- Reachability analysis uses only dependencies that are already installed (e.g.
  in `.venv`, `vendor/` or the module cache), and reports missing ones as
  install failures.

## 2.11.5

### Changed: bump pinned Coana CLI to 15.13.2

- Bumped the pinned reachability engine (the Coana CLI) from `15.13.0` to
  `15.13.2`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.11.4

### Fixed: bump `brotli` and `brotlicffi` to patched versions

- Bumped the pinned `brotli` (CPython) from `1.2.0` to `1.2.1` and `brotlicffi`
  (other implementations) from `1.2.0.2` to `1.2.1.0`, which fix
  CVE-2026-111497 (GHSA-9v8h-qqgm-4m35), an out-of-bounds write in the Brotli
  decoder. The pins are exact, so earlier releases couldn't be installed
  alongside the patched versions.

### Fixed: find the reachability facts file when `--target-path` isn't the working directory

- `--only-facts-file` and `--reach-use-only-pregenerated-sboms` now submit the
  facts file, and `--reach` no longer warns `Facts file not found`.

### Changed: update the Docker image's PyPy to 3.12

- The amd64 Docker image now ships PyPy `8.0.1` (Python 3.12), up from PyPy
  `7.3.20` (Python 3.11). The reachability engine uses it to speed up Python
  analysis.

### Changed: bump pinned Coana CLI to 15.13.0

- Bumped the pinned reachability engine (the Coana CLI) from `15.12.11` to
  `15.13.0`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.11.3

### Fixed: finish rejecting the compromised eMudhra intermediate CAs

- `socketsecurity` now requires `certifi>=2026.10.19`. Previously only the
  Docker image's lockfile pinned it, so `pip install socketsecurity` could keep
  an older CA bundle that trusts the compromised intermediates.
- The Docker image upgrades `pip` to `26.2.2` or newer. Earlier versions use
  their own vendored CA bundle, which still trusted them.

### Changed: bump the Socket Python SDK to 3.6.1

- Bumped the pinned Socket Python SDK (`socketdev`) from `3.6.0` to `3.6.1`,
  which also requires `certifi>=2026.10.19`.

## 2.11.2

### Fixed: stop trusting the compromised eMudhra intermediate CAs

- The CLI and every tool in the Docker image now reject certificates issued
  from the compromised eMudhra intermediate CAs.
- Bumped `certifi` to `2026.10.19` and the image's bundled `uv` to `0.13.4`.
- The image now takes Node.js from the official `node:24-alpine` image (`24.22.1`)
  instead of Alpine's `nodejs` package, which hasn't shipped Node's fix.

### Changed: bump pinned Coana CLI to 15.12.11

- Bumped the pinned reachability engine (the Coana CLI) from `15.12.10` to
  `15.12.11`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.
- Coana CLI `15.12.11` requires Node.js 22.13 or later (previously 20). On an older Node,
  `--reach` fails with exit code 3 (with `--disable-blocking`, the scan continues without
  reachability results). The Docker image already ships a newer Node, but if you run the CLI
  directly (for example in CI), upgrade Node before upgrading the Socket CLI.

## 2.11.1

Version 2.11.0 was never published to PyPI or Docker Hub; its changes ship
here.

### Changed: bump pinned Coana CLI to 15.12.10

- Bumped the pinned reachability engine (the Coana CLI) from `15.12.8` to
  `15.12.10`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.11.0

### Changed: download the Coana CLI from Socket instead of npm

- The Coana CLI is now downloaded from Socket's servers instead of npm, and is now cached in
  `$XDG_CACHE_HOME/socket/coana` (`~/.cache/socket/coana` by default).
- The `SOCKET_CLI_COANA_LAUNCHER` environment variable no longer has an effect.

## 2.10.12

### Changed: bump pinned @coana-tech/cli to 15.12.8

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.12.7` to
  `15.12.8`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.11

### Changed: bump pinned @coana-tech/cli to 15.12.7

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.12.3` to
  `15.12.7`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.10

### Changed: bump pinned @coana-tech/cli to 15.12.3

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.12.1` to
  `15.12.3`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.9

### Changed: bump pinned @coana-tech/cli to 15.12.1

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.11.6` to
  `15.12.1`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.8

### Changed: bump pinned @coana-tech/cli to 15.11.6

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.11.5` to
  `15.11.6`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.7

### Changed: bump pinned @coana-tech/cli to 15.11.5

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.11.4` to
  `15.11.5`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.6

### Fixed: default-branch detection in single-branch CI checkouts

- Repositories whose default branch isn't `main` or `master` are detected as the
  default branch again when the checkout has no `origin/HEAD`, as with
  `actions/checkout`. The CLI reads the default branch from the GitHub event
  payload or asks the remote, before falling back to `main`/`master`. Scans on
  those branches become the branch head again.
- GitLab's `CI_DEFAULT_BRANCH` and Buildkite's `BUILDKITE_PIPELINE_DEFAULT_BRANCH`
  now apply to every default-branch check, including whether the commit is on
  the default branch.

## 2.10.5

### Changed: bump pinned @coana-tech/cli to 15.11.4

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.11.3` to
  `15.11.4`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.4

### Changed: bump pinned @coana-tech/cli to 15.11.3

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.11.0` to
  `15.11.3`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.3
### Changed: bump pinned @coana-tech/cli to 15.11.0
- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.55` to
  `15.11.0`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.2

### Changed: bump pinned @coana-tech/cli to 15.10.55

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.54` to
  `15.10.55`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.1

### Changed: bump pinned @coana-tech/cli to 15.10.54

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.51` to
  `15.10.54`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.10.0

### Fixed

- `--base-commit-sha` now sets the range changed-file detection reads, so a manifest
  changed anywhere between that commit and HEAD triggers a comparison. Previously only
  a recognized GitHub, GitLab, Bitbucket, or Buildkite pull request read a full range,
  and every other run saw the current commit alone.
- A base commit that cannot be resolved in the checkout now warns instead of narrowing
  the comparison to a single commit.
- A full scan reports its findings as repository findings rather than new ones, and
  labels its link `Report Url`. The summary states why the counts do not affect the
  exit code.
- Removed and replaced packages with a namespace no longer render a duplicated purl in
  the dependency overview comment.

- The 200-character cap on the commit message now applies to the value read from the
  repository, not only to `--commit-message`. A truncated message ends in `...` and the
  truncation is reported at INFO.
- A full scan refused for its size (HTTP 413, 414 or 431) now distinguishes possible
  upload-size and request-metadata causes and reports what to shorten.

### Changed

- `--ignore-commit-files` is documented as forcing a comparison, which is what it does.
  The CLI reference and `--help` described it as forcing a full scan.

## 2.9.7

### Changed: bump pinned @coana-tech/cli to 15.10.51

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.48` to
  `15.10.51`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.9.6

### Changed: bump pinned @coana-tech/cli to 15.10.48

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.46` to
  `15.10.48`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.9.5

### Changed: bump pinned gitpython to 3.1.62 and soupsieve to 2.9.2

- Bumped `gitpython` from `3.1.59` to `3.1.62` (CVE-2026-87817, CVE-2026-87818,
  CVE-2026-87819) and the transitive `soupsieve` pin from `2.8.4` to `2.9.2`
  (GHSA-gjv8-xp57-g29c, GHSA-j934-xhv5-fg8f).
- Normalized the `gitpython` requirement to its lowercase PEP 503 name.

### Changed: audit the locked dependencies on a schedule

- `pip-audit` moved out of the Unit Tests workflow into a new Dependency Audit
  workflow that also runs daily, so advisories published against unchanged pins
  are reported on their own schedule rather than on the next push.

## 2.9.4

### Changed: bump pinned @coana-tech/cli to 15.10.46

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.45` to
  `15.10.46`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.9.3

### Changed: bump pinned @coana-tech/cli to 15.10.45

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.44` to
  `15.10.45`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.9.2

### Changed: bump pinned @coana-tech/cli to 15.10.44

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.43` to
  `15.10.44`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.9.1

### Changed: bump pinned @coana-tech/cli to 15.10.43

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.41` to
  `15.10.43`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.9.0

### Added: patched versions in human-readable security output

- The native console alert table now includes a `Patched Version` column,
  populated from `props.firstPatchedVersionIdentifier` when the API provides it.
- GitHub pull request and GitLab merge request security comments now show the
  patched version in each applicable alert's details.

### Fixed: CLI scans retain pull request context in the Socket Dashboard

- Pull request numbers are detected from standard GitHub Actions, GitLab CI,
  and Azure Pipelines environments when `--pr-number` is not supplied. An
  explicitly supplied value, including `0`, remains authoritative.
- The Buildkite workflow and CI/CD guide now forward `BUILDKITE_PULL_REQUEST`
  explicitly and document provider selection for Dashboard PR association. With
  `--integration github` or `--integration gitlab`, the repository slug and host
  for the link are read from `BUILDKITE_REPO`, covering self-hosted installations.
- `--scm github` and `--scm gitlab` now imply the matching scan integration
  unless `--integration` is explicitly supplied.
- Diff scans include the detected pull request or merge request URL as their
  external link, allowing Dashboard reports to retain their CI change context.
  Re-running a comparison over an already-compared scan pair now applies the
  link to the existing diff scan instead of leaving that report unassociated.
- A `--pr-number` value that is not a positive integer is now normalized to `0`
  before the GitHub adapter reads it, so Buildkite's `false` on a branch build no
  longer makes that build look like a pull request event.

### Changed: GitHub and GitLab branch pipelines create full scans

- With `--scm github` or `--scm gitlab`, only pull request and merge request
  events create diff scans. Every other pipeline, including default-branch
  pushes, creates a full scan. The detected event type is authoritative:
  `--enable-diff` and `--ignore-commit-files` no longer opt an SCM branch run
  into comparison mode.
- Those runs no longer set a blocking exit code. A full scan has no baseline, so
  it cannot distinguish newly introduced alerts from pre-existing ones; the CLI
  now behaves as if `--disable-blocking` was supplied, matching how it already
  treats a run with no supported manifest files. Pull request and merge request
  pipelines are unaffected and still block.
- `--generate-license` and `--legal-format fossa` fetch the package list on this
  path, so attribution files generated from a branch pipeline are complete rather
  than empty.
- Console-only full scans link to the Socket report and state that findings were
  not fetched for console output instead of presenting an empty local alert list
  as "No issues found."
- License enrichment keeps the package namespace in PURL requests and response
  matching, so scoped npm packages and namespaced Maven packages receive their
  license details.

### Changed: `@SocketSecurity ignore` requires write access

- An ignore command suppresses a security alert, but the CLI honored one from any
  commenter, including a drive-by comment from someone with no access to the
  repository. Commands are now accepted only from an author with write access.
- On GitHub this is read from the effective repository permission and cached per
  commenter for the run. Write, maintain, or admin access is required; relationship
  labels such as `MEMBER` and `COLLABORATOR` are not treated as permissions.
- A 404 from GitHub's collaborator-permission endpoint is treated as a definitive
  denial rather than an unreadable permission, so the default `enforce` policy does
  not honor ignore commands from users outside the repository.
- GitLab notes carry no equivalent field, so project membership is read once per
  run (only when an ignore command is present) and Developer or above is required.
  If that lookup cannot be answered — a `CI_JOB_TOKEN` generally cannot read the
  members API — the command is still honored and a warning names the author, so
  enabling this does not silently break pipelines that relied on ignore commands.
  Use a `GITLAB_TOKEN` with API read access to get enforcement.
- A rejected command is logged and is also absent from the ignore telemetry, which
  records what was acted on. No acknowledgement reaction is added to a comment that
  was not honored.
- `--ignore-authorization` selects the policy: `enforce` (default) requires write
  access and honors the command with a warning where the provider cannot report it,
  `strict` rejects it in that case instead, and `off` performs no check.

### Fixed: GitLab authentication fallback never ran

- When a GitLab token's type cannot be inferred from its shape, the CLI guesses
  between Bearer and PRIVATE-TOKEN and retries once under the other scheme on a
  401. That retry never happened: the retry caught `requests.exceptions.HTTPError`,
  but the HTTP client translates every request error into `APIFailure` first, so a
  misclassified token failed the run instead of falling back.
- API failures raised by the CLI's HTTP client now carry their HTTP status code.
  Without it a 401 was indistinguishable from any other failure, and
  `is_transient_error` could not classify one either.
- The CLI's `APIFailure` now subclasses the SDK exception of the same name. They
  were independent types, so an `except APIFailure` importing the SDK's — which is
  what every handler in `socketsecurity.core` does — did not catch a failure raised
  by the HTTP client.

### Fixed: pull request and merge request comment accuracy

- Per-alert ignore instructions now use ecosystem-qualified package names and
  accept scoped packages while remaining compatible with older bare-name replies.
  A leading npm scope is no longer mistaken for an ecosystem, so
  `ignore @types/node@*` no longer also ignores the package named `node`.
- Ignore telemetry uses the same package matcher as alert suppression, so legacy
  bare-name commands generate an event for the alert they suppress.
- Dependency overviews preserve added, updated, removed, and replaced package
  classifications instead of presenting updates as new dependencies. Added and
  updated rows keep their diff badge; removed and replaced, which have no
  published badge, use a text label.
- Shared security comment copy no longer describes GitLab merge request output
  as Socket for GitHub.
- Updating a security comment in the legacy table format no longer raises on a
  malformed row. Each row was unpacked through four consecutive splits with no
  bounds checks, so a cell carrying an extra `|`, a package cell that is not a
  markdown link, or a name with no version ended the run before it reported
  status — and a scoped package name in Socket's own table was enough to trigger
  it. Rows are now parsed defensively, and a row that cannot be read keeps its
  alert reported. Ignore commands for a scoped package are accepted there in both
  the ecosystem-qualified and bare forms.
- Server URLs read from `GITHUB_SERVER_URL` and `CI_SERVER_URL` are validated as
  http(s) URLs before being composed into a diff scan's external link, matching
  the check already applied to the other repository URLs read from CI.
- Repository-derived values are escaped before they are rendered into a pull
  request or merge request comment. Manifest paths and sources are file paths from
  the scanned repository, and alert text comes from the API; neither is markup the
  CLI authored, so both are now escaped at the point they are interpolated. The
  alert markers can no longer be terminated early by a package name. Slack, Jira
  and console output are unchanged, since none of them render HTML.
## 2.8.3

### Fixed: GitLab report serialization and workspace baselines

- Full-scan package identities and Socket links now preserve namespaced packages
  when the SDK returns enum-backed ecosystem values.
- Namespaced package links separate the namespace from the name instead of
  concatenating them, so Maven links no longer fuse groupId and artifactId into a
  single unresolvable path segment. A namespaced package whose namespace is
  missing now logs a warning rather than emitting a broken link silently.
- GitLab dependency-scanning reports emit CVE and GHSA identifiers from current
  API fields while remaining compatible with legacy CVE data.
- GitLab report findings record the manifest they came from when the package's
  introducing chain is unavailable, instead of reporting the location as
  `unknown`, and report whether a dependency is direct from the package record
  rather than inferring it from a dependency-path string that is never produced.
- `--base-commit-sha` degrades to the nearest scanned ancestor of the requested
  commit instead of failing the run, and logs which commit was used and how far
  back it is. Squash merges, rebases, and multi-commit pushes all leave a merge
  base unscanned even when default-branch scanning is configured correctly. The
  lookup follows paginated scan history and the run still fails when no scanned
  ancestor is reachable or the exact-commit lookup itself fails.
- Implicit diff baselines are selected from the same workspace, scan type,
  repository, and default branch, including when no workspace is supplied. A
  baseline lookup that fails is reported as an API error instead of resolving to
  an empty baseline, and temporary scans are skipped when selecting one.
## 2.8.2

### Changed: bump pinned @coana-tech/cli to 15.10.41

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.40` to
  `15.10.41`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.8.1

### Changed: bump pinned @coana-tech/cli to 15.10.40

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.39` to
  `15.10.40`. See the
  [reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
  for engine changes.

## 2.8.0

### Changed: improve monorepo scan diagnostics and guidance

- Added aggregate scan configuration, manifest-count, baseline-selection, and
  fallback diagnostics without listing submitted manifest paths.
- Clarified monorepo scan scoping, workspace flags, CI path filters, and timeout
  behavior, with a changed-workspace GitHub Actions example.

### Changed: bump socketdev to 3.6.0

- Bumped the pinned SDK (`socketdev`) from `3.5.0` to `3.6.0`. Its package-type
  enum gained ten members — `alpm`, `chrome`, `clawhub`, `edge-extension`,
  `firefox-extension`, `qpkg`, `socket`, `swid`, `vscode` and
  `vscode-extension` — so artifacts of those types are now reported under their
  own type instead of falling back to `unknown`.

### Fixed: apply configured exit codes to API failures

- Full-scan and streamed-diff API failures now use the configured infrastructure
  error exit code instead of the security-finding exit code.

### Fixed: mid-severity findings were dropped from the Slack summary

- The Slack reachability formatter keyed every severity lookup on `medium`,
  but the API sends `middle`. A mid-severity finding therefore missed all of
  them at once: it was not counted, so the summary always read `Medium: 0`; it
  was excluded from `total_findings`, which can drive the "and N more" count
  negative; and it sorted at the default order of 4, below `low`, so it was the
  first thing truncated when the Slack block limit was reached.
- Severity is now normalized to one spelling when an alert is read, matching
  how the GitLab and PR-comment paths already handle both forms. The findings
  themselves were always listed; only the counts, ordering and truncation were
  wrong.

## 2.7.2

### Changed: bump pinned @coana-tech/cli to 15.10.39

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.36` to
  `15.10.39`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.7.1

### Changed: bump pinned @coana-tech/cli to 15.10.36

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.32` to
  `15.10.36`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.7.0

### Fixed: unreadable reachability facts no longer report a blocking package

- Scans with no supported manifest files uploaded a zero-byte `.socket.facts.json`
  placeholder. The API cannot parse that, and answers by adding a
  `generic/invalid-socket-facts@1.0.0` artifact to the scan, which the CLI then reported
  as a new blocking package with no manifest file and no introducing dependency —
  failing the run and, on pull requests, leaving a security comment that could not be
  acted on. The placeholder is now an empty but well-formed facts document.
- When the API does report `generic/invalid-socket-facts` (a diagnostic for a facts file
  it could not parse, not a real dependency), the CLI now excludes it from scan results
  and logs a warning instead. It no longer blocks a run, appears in reports, or triggers
  a pull request comment.
- Each placeholder is written to its own temporary directory. Two CLI runs sharing a
  temporary directory previously used the same path and could remove each other's
  placeholder mid-upload.

### Fixed: pull request comments no longer show orphaned tags or an empty table

- Optional sections that rendered as empty, such as the ignore instructions
  suppressed by `--disable-ignore`, left a whitespace-only line in the alerts
  table. That line closed the surrounding HTML block, and the indented
  `</blockquote></details>` tags after it were rendered as a literal code block.
  Generated comment markup now omits blank lines and stays under the indentation
  that starts a code block.
- Alert descriptions, suggestions and license findings are collapsed onto a
  single line so multi-line API text cannot break the table markup either.
- When a pull request has no alerts left to report, the security comment is
  replaced with a short confirmation instead of keeping the "Caution" banner
  above a table with no rows. This happens both when a later commit resolves
  every alert and when every alert is ignored by comment. The comment marker is
  preserved, so a commit that reintroduces an alert updates the same comment
  rather than posting a second one.
- `@SocketSecurity ignore-all` now applies to comments written by CLI versions
  before 2.0.55, which use the older Markdown alerts table. The check was made
  once per ignore command, and an ignore-all comment produces none, so no rows
  were removed.

### Fixed: `--disable-security-issue` and `--disable-overview` now suppress the comment entirely

- Both flags were checked only after testing whether a comment of that type was
  already on the pull request, so they suppressed the first post and then
  updated that comment on every later run. `--disable-security-issue` in
  particular kept refreshing an existing comment with the full alerts table.
- The flags now mean the CLI does not manage that comment at all. An existing
  comment is left untouched rather than being rewritten, since a body claiming
  no alerts would be inaccurate when reporting is merely switched off.
- The decision moved into `should_write_comment()` so it is covered directly by
  tests.

## 2.6.11

### Changed: bump pinned @coana-tech/cli to 15.10.32

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.28` to
  `15.10.32`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.6.10

### Changed: bump pinned @coana-tech/cli to 15.10.28

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.27` to
  `15.10.28`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.6.9

### Changed: bump pinned @coana-tech/cli to 15.10.27

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.25` to
  `15.10.27`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.6.8

### Changed: bump pinned @coana-tech/cli to 15.10.25

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.23` to
  `15.10.25`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.
## 2.6.7

### Changed: bump pinned @coana-tech/cli to 15.10.23

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.16` to
  `15.10.23`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.6.6

### Changed: faster local scan setup for large repositories

- Manifest discovery now uses one filesystem walk per scan root and prunes
  excluded directories before descent.
- Pull request scans use local Git refs first and fetch only missing history.
  Buildkite pull request metadata is now supported directly.
- Supported manifest patterns are cached per invocation, and discovered
  manifests are reused during scan creation.
- Added timings for initialization, Git operations, changed-file detection,
  pattern lookup, and manifest discovery.

### Changed: scan comparisons no longer fetch unused artifacts

- Scan comparisons omit unchanged artifacts unless an enabled output needs them.
- Diff scans poll more frequently and log identifiers and timing details for
  easier troubleshooting.
- Documented the `diff-scans:create`, `diff-scans:list` and `full-scans:list`
  token scopes required by the optimized comparison path.

## 2.6.5

### Changed: bump pinned @coana-tech/cli to 15.10.16

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.13` to
  `15.10.16`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.6.4

### Changed: bump pinned @coana-tech/cli to 15.10.13

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.4` to
  `15.10.13`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

### Changed: bump pinned GitPython to 3.1.59

- Bumped `GitPython` from `3.1.57` to `3.1.59`, picking up the security fixes
  released in GitPython 3.1.58 and 3.1.59. None of the affected GitPython APIs
  are used by this CLI.

## 2.6.3

### Fixed: SBOM fetch failures no longer produce empty reports

- `Core.get_sbom_data` now raises `APIFailure` when the full-scan stream fetch
  fails, so the run exits through the CLI's API-error handling (exit code 3 by
  default; `--disable-blocking` still exits 0) instead of writing empty
  GitLab dependency-scanning, license, and SARIF reports.
- The underlying stream-parse failure was fixed in `socketdev` 3.4.2 (already
  pinned to `3.5.0`): unrecognized purl types such as `generic` now resolve
  instead of raising, and individual unparseable artifacts are skipped rather
  than failing the whole response.

### Changed: bump pinned @coana-tech/cli to 15.10.4

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.3` to
  `15.10.4`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

### Changed: dependency updates and dev/test dependency pinning

- Bumped pinned runtime dependencies (`beautifulsoup4` `4.15.0`,
  `markdown` `3.10.3`).
- Pinned the `test` and `dev` dependency groups to exact versions, extending
  the exact-pinning policy introduced in 2.6.0 to all dependency groups.
- Updated GitHub Actions used in CI workflows. No effect on the installed
  CLI.

## 2.6.1

### Changed: scan comparison now polls the diff-scans endpoints

- Diff mode no longer holds a single idle HTTP connection open while the API
  computes the scan comparison. The CLI now creates a diff-scan resource
  (`POST /orgs/{org}/diff-scans/from-ids`) and polls
  `GET /orgs/{org}/diff-scans/{id}?cached=true` with short, bounded requests
  until the comparison is ready (HTTP 200 instead of 202). This fixes
  intermittent `Connection reset by peer` failures on the final comparison
  step when scans take several minutes to compare and network middleboxes
  (e.g. Azure NAT gateways, which default to a 4-minute TCP idle timeout)
  reap the idle connection.
- Duplicate scan pairs are resolved after an HTTP 409 and then polled through
  the same cached endpoint. This avoids automatically following the API's 302
  duplicate redirect with an uncached, potentially long-lived GET request.
- The change is transparent: no flags or workflow changes are needed. If the
  org API token is missing the `diff-scans:create`, `diff-scans:list` or
  `full-scans:list` scopes — or the new flow fails for any other reason — the
  CLI logs a warning and falls back to the legacy streaming comparison.
- Requires the pinned `socketdev==3.5.0` SDK.

## 2.6.0

### Changed: pin all Python dependencies

- Pinned every runtime dependency in `pyproject.toml` to an exact version;
  several were previously unpinned or open ranges.
- Replaced the `bs4` shim package with a direct, pinned `beautifulsoup4`
  dependency (the shim provided no version control over the actual library).
- Pinned the bundled `socketdev` SDK to `3.5.0` (previously `>=3.3.0,<4.0.0`).
- Docker images now install Python dependencies from the committed `uv.lock`
  with pip hash verification (`--require-hashes`), so image builds no longer
  resolve dependency versions from PyPI at build time. `pip check` validates
  the environment after install.
- Pinned the `hatchling` build backend and the `uv` binary used in the
  Dockerfile.

### Changed: e2e reachability jobs retry transient empty results

- Reachability e2e runs that report success with no alerted components in the
  facts file are retried up to three times as a suspected transient backend
  failure. After retries, only the known zero-project backend signature is
  classified as inconclusive — any other empty result still fails — and e2e
  jobs upload their logs and reports as diagnostics on failure.

## 2.5.9

### Changed: bump pinned @coana-tech/cli to 15.10.3

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.2` to
  `15.10.3`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.5.8

### Changed: bump pinned @coana-tech/cli to 15.10.2

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.10.0` to
  `15.10.2`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.5.7

### Changed: bump pinned @coana-tech/cli to 15.10.0

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.9.6` to
  `15.10.0`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.5.6

### Changed: bump pinned @coana-tech/cli to 15.9.6

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.9.5` to
  `15.9.6`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.5.5

### Changed: bump pinned @coana-tech/cli to 15.9.5

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.9.4` to
  `15.9.5`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.5.4

### Changed: bump pinned @coana-tech/cli to 15.9.4

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.9.2` to
  `15.9.4`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.5.3

### Changed: bump pinned @coana-tech/cli to 15.9.2

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.9.1` to
  `15.9.2`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.5.2

### Changed: bump pinned @coana-tech/cli to 15.9.1

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.9.0` to
  `15.9.1`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.5.1

### Changed: bump pinned @coana-tech/cli to 15.9.0

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.8.8` to
  `15.9.0`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.5.0

### Added: `--base-scan-id` / `--base-commit-sha` diff baseline overrides

- New mutually exclusive flags to control which full scan a diff is compared
  against, instead of always using the repository's latest head scan:
  - `--base-scan-id <id>` diffs against that full scan ID verbatim.
  - `--base-commit-sha <sha>` diffs against the most recent full scan created
    from that commit — e.g. the PR's merge base from
    `git merge-base origin/main HEAD` — so PR diffs are not polluted by
    default-branch commits the PR never branched from.
- A `--base-commit-sha` with no matching full scan is a hard error (exit code 3,
  or `--exit-code-on-api-error`; exit 0 with `--disable-blocking`) rather than a
  silent fallback to the head scan, since diffing against the wrong baseline
  misreports which alerts a PR introduces.
- Both flags are also settable via `--config` files (`base_scan_id`,
  `base_commit_sha`).
- **Requirement:** `--base-commit-sha` looks up an existing scan — it does not
  create one. Using it requires CI to run `socketcli` on every commit that lands
  on the default branch; see the "Diffing against the merge base" note in
  `docs/cli-reference.md` for the failure modes and a backfill pattern.

## 2.4.20

### Changed: bump pinned @coana-tech/cli to 15.8.8

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.8.5` to
  `15.8.8`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.4.19

### Changed: bump pinned @coana-tech/cli to 15.8.5

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.8.4` to
  `15.8.5`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.4.18

### Changed: bump pinned @coana-tech/cli to 15.8.4

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.8.1` to
  `15.8.4`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.4.17

### Changed: bump pinned @coana-tech/cli to 15.8.1

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.6.7` to
  `15.8.1`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.4.16

### Changed: bump pinned @coana-tech/cli to 15.6.7

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.6.1` to
  `15.6.7`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.4.15

### Changed: bump pinned @coana-tech/cli to 15.6.1

- Bumped the pinned reachability engine (`@coana-tech/cli`) from `15.5.9` to
  `15.6.1`. See the [Coana changelogs](https://docs.coana.tech/changelogs) for
  engine changes.

## 2.4.14

### Changed: bump pinned @coana-tech/cli to 15.5.9

- Bumped the pinned `@coana-tech/cli` version to `15.5.9` (previously `15.5.7`).

## 2.4.13

### Changed: reachability analysis types now use full names instead of "Tier 1/2/3"

- Reachability analysis types are referred to by their full names instead of the
  "Tier 1/2/3" numbering: **Full application reachability** (formerly Tier 1),
  **Precomputed reachability** (formerly Tier 2), and **Dependency reachability**
  (formerly Tier 3). This updates `--help` text, command output, log messages, and docs
  only — wire-format values such as the `socket_tier1` scan type are unchanged for
  backward compatibility. See the reachability section in `docs/cli-reference.md` for the
  old→new name mapping.
- Bumped the pinned `@coana-tech/cli` version to `15.5.7`.

## 2.4.12

### Changed: consolidated coana launcher env vars into `SOCKET_CLI_COANA_LAUNCHER`

- The reachability launcher is now tuned via a single `SOCKET_CLI_COANA_LAUNCHER`
  environment variable (mirroring the Socket Node CLI): `auto` (default when unset; try
  `npx` first, fall back to `npm install` + `node` on launcher-level failures),
  `npm-install` (skip `npx` entirely), or `npx` (never fall back). An unrecognized value
  logs a warning and behaves as `auto`.
- The legacy `SOCKET_CLI_COANA_FORCE_NPM_INSTALL` and `SOCKET_CLI_COANA_DISABLE_NPM_FALLBACK`
  variables remain supported for back-compat when `SOCKET_CLI_COANA_LAUNCHER` is unset, but
  are deprecated and no longer documented.

## 2.4.11

### Changed: units for `--reach-analysis-timeout` and `--reach-analysis-memory-limit`

- `--reach-analysis-timeout` now accepts a duration with an optional unit suffix — `s`, `m`
  or `h` (e.g. `90s`, `10m`, `1h`). `--reach-analysis-memory-limit` now accepts a size with an
  optional unit suffix — `MB` or `GB`, case-insensitive (e.g. `512MB`, `8GB`). The value is
  passed through verbatim to the reachability engine (`@coana-tech/cli`), which owns parsing
  and validation, so error messages come from a single source of truth.
- Backward compatible: a bare number is still accepted (seconds for the timeout, MB for the
  memory limit), exactly as before. This legacy form is no longer documented but keeps working.
- Bumped the pinned `@coana-tech/cli` version to `15.5.0`, which ships the unit parser.

## 2.4.10

### Added: opt directories back into manifest discovery via `--include-dirs`

- New `--include-dirs` flag (comma-separated directory names) that re-includes directories
  the CLI excludes from manifest discovery by default. The default exclude list
  (`node_modules`, `bower_components`, `jspm_packages`, `__pycache__`, `.venv`, `venv`,
  `build`, `dist`, `.tox`, `.mypy_cache`, `.pytest_cache`, `*.egg-info`, `vendor`) is a sane
  default, but some projects keep manifest files under those names — e.g. `build/requirements.txt`.
  Pass `--include-dirs build,dist` to scan them. Names are matched against any path segment,
  mirroring how the default exclude list is applied.
- `--include-module-folders` now functions as documented: it re-includes the JS/TS module
  folders (`node_modules`, `bower_components`, `jspm_packages`) as a group. Previously the
  flag was accepted but had no effect.

## 2.4.9

### Added: opt-in streaming log channel via `--upload-logs`

- New `--upload-logs` flag (default off). When set, each CLI invocation registers a run, reports a per-run status (`in_progress` / `success` / `failure` / `cancelled`), and uploads a transcript of its own log output to the Socket backend for that run, visible in the Socket admin views. The transcript is captured regardless of the local `--enable-debug` state; the existing terminal verbosity is unchanged.
- New `--no-upload-logs` flag (mutually exclusive with `--upload-logs`) explicitly opts the run out of uploading logs, even when an org-level override would otherwise enable it. Use this when you need a guaranteed no-upload guarantee (e.g. legal/consent reasons).
- The Socket backend can also force-enable streaming for specific orgs in the absence of an explicit opt-out. The feature is best-effort — registration or upload failures silently degrade and never block the scan.

## 2.4.8

### Fixed: retry transient full-scan upload failures

- The full-scan upload (`POST /orgs/<org>/full-scans`) now retries transient
  gateway/connection failures — HTTP 502/503/504/408, dropped or reset connections, and
  request timeouts — up to 3 total attempts with increasing waits (~10s, then ~30s, plus
  jitter). Such failures are intermittent and a retried upload almost always succeeds.
  In these failure modes the server never finished reading the request body, so no scan
  was created and a retry does not duplicate one; in the rare case where a gateway
  timeout races a request the server later completes, the extra scan is benign and
  superseded by the retried one (as if the CLI had run twice).
  Non-transient errors (400/401/403/404/429 and error payloads) are never retried. Each
  retry logs a warning explaining what failed and when the next attempt happens.
- Requires `socketdev>=3.3.0`: the SDK now records the HTTP status code on the exceptions
  it raises and owns the transient-vs-deterministic classification
  (`APIFailure.is_transient_error()`), so the CLI no longer parses status codes out of
  exception message text.

## 2.4.7

### Changed: pin @coana-tech/cli version; auto-update is now opt-in

- Reachability analysis now runs a fixed `@coana-tech/cli` version pinned to this CLI release
  (`15.3.24`) via `npx`, instead of silently pulling the latest published version on every run.
  Engine version changes now ride with the Socket Python CLI release (standard `pip` upgrade),
  giving advance notice of analysis-engine changes.
- The CLI no longer runs `npm install -g @coana-tech/cli`; an existing global install is left
  untouched (never auto-updated or downgraded).
- Opt into always-newest with `--reach-version latest`; pin an explicit version with
  `--reach-version <semver>` (unchanged).
- Runs the engine via `npx --yes --force` (the same flags the Socket Node CLI passes for
  coana); `--yes` skips npx's interactive install prompt so non-interactive/CI runs don't hang.
- Added an `npm install` + `node` fallback for when the `npx` launcher is missing or fails
  before the engine starts. The installed engine is cached per version for the process
  lifetime (installs once). Tunable via `SOCKET_CLI_COANA_FORCE_NPM_INSTALL` (use the fallback
  as the primary path) and `SOCKET_CLI_COANA_DISABLE_NPM_FALLBACK` (never fall back). `node` is
  now part of the up-front prerequisite check. Also strips `npm_package_*` env vars before
  spawning the engine to avoid `E2BIG` in large monorepos.

## 2.4.6

### Docs: reachability reference corrections

- Documented the `uv` and Enterprise-plan prerequisites the CLI enforces **before** running
  reachability (exit code 3 if unmet), and clarified that per-ecosystem build toolchains
  (JDK / .NET / Go / a compatible Python interpreter) are checked by the analysis engine at
  runtime, not pre-checked by the CLI.
- Corrected the `--reach-min-severity` values to `info, low, moderate, high, critical`.
- Documented the previously-undocumented reachability flags: `--reach-enable-analysis-splitting`,
  `--reach-detailed-analysis-log-file`, `--reach-lazy-mode`, and `--reach-use-only-pregenerated-sboms`.
- Clarified that `--only-facts-file` submits only the facts file when **creating** the full scan
  (it does not require a pre-existing scan).
- Documentation-only; no functional code changes.

## 2.4.5

### Changed: Bump required SDK version to `>=3.2.1`

- Picks up `socketdev 3.2.1`.
- No CLI logic changes.

## 2.4.4

### Changed: Bump required SDK version to `>=3.2.0`

- Picks up `socketdev 3.2.0`, which adds `OTHER = "other"` to `SocketCategory`
  so the backend's `other` alert category no longer trips the
  "Unknown SocketCategory" warning fallback (SDK PR #85).
- No CLI logic changes.

## 2.4.3

### Added: unified `--exclude-paths` for manifest discovery and reachability

- New `--exclude-paths` flag (comma-separated globs) that excludes matching paths from
  BOTH SCA manifest discovery and reachability analysis. Patterns are scan-root-relative
  anchored globs (`*` does not cross `/`, `**` does), matching the Node CLI's behavior.
- Pattern validation rejects unsupported forms (negation, absolute paths, `..` traversal,
  and match-everything patterns). Patterns may be supplied on the CLI as a comma-separated
  string or via a `--config` file list.
- `--reach-exclude-paths` is now deprecated in favor of `--exclude-paths`. It still works
  (and is unioned into the Coana `--exclude-dirs` argument) but is marked deprecated in
  `--help` and warns at runtime.

## 2.4.2

### Added: reachability flag and Coana environment alignment with the Node CLI

- New `--reach-disable-external-tool-checks` flag (passes `--disable-external-tool-checks`
  to the Coana CLI).
- New `--reach-debug` flag to enable Coana debug output (`--debug`) independently of the
  global `--enable-debug`.
- Node-style `--reach-analysis-timeout` and `--reach-analysis-memory-limit` are now the
  primary flag names; the previous `--reach-timeout` / `--reach-memory-limit` continue to
  work as hidden aliases.
- The Coana subprocess now receives `SOCKET_CLI_VERSION` and `SOCKET_CALLER_USER_AGENT` so
  calls are attributed to the Python CLI. Proxies continue to work via the inherited
  `HTTPS_PROXY` / `HTTP_PROXY` environment variables, which Coana reads itself.
- `SOCKET_REPO_NAME` / `SOCKET_BRANCH_NAME` are no longer forwarded to Coana when the repo
  and branch are the default sentinels, avoiding cross-run reachability cache-bucket
  collisions.
- Tier 1 reachability finalize now retries with exponential backoff instead of giving up on
  the first transient error.

## 2.4.1

### Added: pyenv in the Docker image

- The `socketdev/cli` Docker image now bundles [pyenv](https://github.com/pyenv/pyenv)
  (pinned to `v2.7.1`) along with the Alpine build dependencies needed to compile
  CPython from source, so the image can build/install arbitrary Python versions on
  demand.
- The CLI itself is unchanged — this release only affects the published Docker image.

## 2.4.0

### Changed: license details are no longer requested on the full-scan diff

- Full-scan diff requests now always set `include_license_details=false`, keeping
  large diff responses smaller and avoiding truncation crashes on large repos.
- Soft breaking change for flag-scripted use: `--exclude-license-details` still
  controls the dashboard report URL, but no longer affects the internal diff
  request. Its `--help` text has been updated to reflect the narrower scope.
- License artifact output is unchanged: `--generate-license` continues to fetch
  license details from the dedicated PURL endpoint.
- Requires `socketdev>=3.1.2`.

## 2.3.1

### New: brotli-compressed `.socket.facts.json` upload

The reachability facts file (`.socket.facts.json`) is now brotli-compressed before it is
uploaded as part of a full scan. The Socket API transparently decompresses any multipart
part named exactly `.socket.facts.json.br` and stores it as plain `.socket.facts.json`, so
the stored result is unchanged — but the on-the-wire payload shrinks dramatically (a
~262 MB facts file compresses to roughly 15–30 MB).

This fixes large tier‑1 reachability scans that previously failed when the uncompressed
facts file exceeded the API's per‑file upload size cap (surfaced to the CLI as an HTTP
4xx/“502”, leaving the scan stuck with no report).

Details:

- Compression happens at the upload boundary (`Core.create_full_scan`); the file on disk is
  left untouched, so local consumers (SARIF/JSON output, tier‑1 finalize, alert selection)
  continue to read the plain `.socket.facts.json`.
- Only a file whose basename is exactly `.socket.facts.json` is compressed (the API matches
  that exact name). A custom `--reach-output-file` name is uploaded uncompressed, as before.
- Empty baseline-scan placeholder files are not compressed.
- Compression never blocks an upload: if it fails for any reason it falls back to uploading
  the plain file, and a partially-written `.socket.facts.json.br` is removed rather than
  left behind in the target directory.
- Adds a `brotli` (CPython) / `brotlicffi` (PyPy) dependency.

## 2.3.0

### New: `--exit-code-on-api-error`

- Added `--exit-code-on-api-error` so CI can distinguish API / infrastructure
  failures from blocking security findings. The default remains `3`; the flag
  only changes behavior when set explicitly.
- `--disable-blocking` still takes precedence and exits `0` for all outcomes.

### New: commit message auto-truncation

- `--commit-message` values longer than 200 characters are now truncated before
  being sent to the API, preventing HTTP 413 errors from oversized query
  parameters.

### Improved: Buildkite log formatting

- Infrastructure errors now emit Buildkite log section markers when
  `BUILDKITE=true`, making those failures easier to find in Buildkite logs.

### Fixed

- `--timeout` is now honored end-to-end: it was only applied to the local
  `CliClient`, but the full-scan diff comparison uses the Socket SDK instance,
  which was constructed without the CLI timeout and defaulted to 1200s.
- `--exclude-license-details` now propagates to the full-scan diff comparison
  request (it was only applied to full-scan params / report URLs before).

## 2.2.93

- Bundled twelve Dependabot dependency updates: `urllib3`, `gitpython`, `python-dotenv`, `pytest`, `uv`, `cryptography`, `pygments`, `requests`, and `idna` (main app), plus `axios`, `requests`, and `flask` (e2e fixtures). `idna` 3.11 → 3.15 includes the fix for CVE-2026-45409.
- Added `.github/dependabot.yml` with grouped weekly updates, a 7-day cooldown, and e2e fixtures excluded.
- Added a `dependabot-review` workflow that runs Socket Firewall (`sfw`) install checks on Dependabot PRs with no API token required.
- Added a `uv.lock` drift check, an import smoke test, and `pip-audit` to the test workflow; skipped e2e tests on Dependabot PRs.
- Tidied `.gitignore` and backfilled missing CHANGELOG entries for `2.2.81`, `2.2.85`, `2.2.86`, `2.2.88`, `2.2.89`, `2.2.91`, and `2.2.92`.

## 2.2.92

- Fixed dependency-overview rendering for unmapped alert types: alert types the SDK
  has no metadata for now fall back to a humanized Title-Cased label (e.g.
  `gptDidYouMean` -> "Possible typosquat attack (GPT)", `SQLInjection` -> "SQL
  Injection") instead of surfacing the raw camelCase identifier.

## 2.2.91

- Added legal/compliance artifact presets (`--legal`) and FOSSA-compatible output
  shapes (`--legal-format fossa`) for license and SBOM reporting.

## 2.2.90

- Migrated license enrichment PURL lookup to the org-scoped endpoint (`POST /v0/orgs/{slug}/purl`) from the deprecated global endpoint (`POST /v0/purl`).

## 2.2.89

- Added `uv.lock` to the version-incrementation CI check so a `pyproject.toml` /
  `__init__.py` version bump without a matching lockfile sync no longer slips through.
- Updated the local Python pre-commit hook to keep `uv.lock` in sync with
  `pyproject.toml` and `socketsecurity/__init__.py` version changes automatically.

## 2.2.88

- Added `bun.lock`, `bun.lockb`, and `vlt-lock.json` to the recognized manifest files
  for Socket scanning, with matching unit-test coverage.

## 2.2.86

- Bumped `socketdev` to `>=3.0.33,<4.0.0` to pick up the SDK fix for unknown alert
  categories (the SDK previously crashed while deserializing diff alerts when the API
  returned a category like `"other"`).
- Normalized diff artifacts with `score=None` to an empty score map in the CLI model
  layer; PR-comment dependency-overview rendering no longer crashes on missing or
  partial score data.
- Defaulted missing badge values to a valid `100%` fallback rather than producing
  invalid badge URLs.

## 2.2.85

- Added four hidden `--reach-continue-on-*` flags in preparation for Coana CLI v15:
  `--reach-continue-on-analysis-errors`, `--reach-continue-on-install-errors`,
  `--reach-continue-on-missing-lock-files`, `--reach-continue-on-no-source-files`.
  Each forwards to the matching Coana flag and opts out of one of Coana v15's new
  halt-by-default behaviors. No-op against today's default Coana version; will take
  effect automatically once Coana v15 becomes the default.

## 2.2.83

- Fixed branch detection in detached-HEAD CI checkouts. When `git name-rev --name-only HEAD` returned an output with a suffix operator (e.g. `remotes/origin/master~1`, `master^0`), the `~N`/`^N` was previously passed through as the branch name and rejected by the Socket API as an invalid Git ref. The suffix is now stripped before the prefix split, producing the bare branch name.

## 2.2.81

- Fixed GitLab security report schema compliance: corrected schema validation errors so
  Socket-produced reports parse cleanly under GitLab's dependency-scanning ingestion.
- Populated scan alert data in the GitLab security report so previously-empty alert
  sections now carry the expected findings.

## 2.2.80

- Hardened GitHub Actions workflows.
- Fixed broken links on PyPI page.

## 2.2.79

- Updated minimum required Python version.
- Tweaked CI checks.

## 2.2.78

- Fixed reachability filtering.
- Added config file support.

## 2.2.77

- Fixed `has_manifest_files` failing to match root-level manifest files.

## 2.2.76

- Added SARIF file output support.
- Improved reachability filtering.

## 2.2.75

- Fixed `workspace` flag regression by updating SDK dependency.

## 2.2.74

- Added `--workspace` flag to CLI args.
- Added GitLab branch protection flag.
- Added e2e tests for full scans and full scans with reachability.
- Bumped dependencies: `cryptography`, `virtualenv`, `filelock`, `urllib3`.

## 2.2.71

- Added `strace` to the Docker image for debugging purposes.

## 2.2.70

- Set the scan to `'socket_tier1'` when using the `--reach` flag. This ensures Tier 1 scans are properly integrated into the organization-wide alerts.

## 2.2.69

- Added `--reach-enable-analysis-splitting` flag to enable analysis splitting (disabled by default).
- Added `--reach-detailed-analysis-log-file` flag to print detailed analysis log file path.
- Added `--reach-lazy-mode` flag to enable lazy mode for reachability analysis.
- Changed default behavior: analysis splitting is now disabled by default. The old `--reach-disable-analysis-splitting` flag is kept as a hidden no-op for backwards compatibility.

## 2.2.64

- Included PyPy in the Docker image.

## 2.2.57

- Fixed Dockerfile to set `GOROOT` to `/usr/lib/go` when using system Go (`GO_VERSION=system`) instead of always using `/usr/local/go`.

## 2.2.56

- Removed process timeout from reachability analysis subprocess. Timeouts are now only passed to the Coana CLI via the `--analysis-timeout` flag.
