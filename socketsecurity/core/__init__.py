import atexit
import contextlib
import copy
import fnmatch
import importlib
import json
import logging
import os
import random
import re
import shutil
import tarfile
import tempfile
import time
from collections.abc import Iterable, Iterator
from dataclasses import asdict
from pathlib import PurePath
from typing import TYPE_CHECKING, ClassVar, NamedTuple, Optional

if TYPE_CHECKING:
    from socketsecurity.config import CliConfig
from git import Repo
from socketdev import socketdev
from socketdev.core.dedupe import Dedupe
from socketdev.exceptions import (
    APIFailure,
    APIInsufficientQuota,
    APIOrganizationNotAllowed,
)
from socketdev.fullscans import DiffArtifacts, FullScanParams, SocketArtifact
from socketdev.org import Organization
from socketdev.repos import RepositoryInfo

from socketsecurity import USER_AGENT, __version__
from socketsecurity.core.classes import Alert, Diff, FullScan, Issue, Package, Purl
from socketsecurity.core.diff_result import (
    DiffScanResult,
    PackageComparisonResult,
    create_diff_scan_result,
    matching_full_scan_url,
    normalize_report_url,
)
from socketsecurity.core.exceptions import APIResourceNotFound
from socketsecurity.core.report_urls import add_query_params
from socketsecurity.exit_codes import IncompleteComparisonError, InfrastructureError

from .resource_utils import check_file_count_against_ulimit
from .socket_config import SocketConfig
from .utils import socket_globs

logging_std = importlib.import_module("logging")


__all__ = [
    "USER_AGENT",
    "Core",
    "__version__",
    "log",
]

version = __version__
log = logging.getLogger("socketdev")

_ALERT_TYPE_TITLE_OVERRIDES = {
    "gptDidYouMean": "Possible typosquat attack (GPT)",
}

_HUMANIZE_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")

# How many full scans to request when resolving a diff baseline. The newest scan is
# usually the one we want, but temporary scans have to be skipped (see
# Core.newest_persisted_scan_id), so a single result is not enough.
SCAN_LOOKUP_PAGE_SIZE = 10

# Bounds on the search for a scanned ancestor when the requested baseline commit has
# no full scan of its own. Full-scan listing pages are matched against bounded local
# history, so the local walk cannot grow without limit.
ANCESTOR_SCAN_LOOKUP_LIMIT = 100
ANCESTOR_WALK_MAX_DEPTH = 100

# Reachability facts-file upload compression.
#
# The Socket full-scan endpoint transparently brotli-decompresses any multipart part
# whose basename is exactly ``.socket.facts.json.br`` and stores it as plain
# ``.socket.facts.json``. Compressing the facts file on upload keeps it well under the
# server's per-file size cap (a ~262 MB facts file compresses to roughly 15-30 MB),
# which is required for large full application reachability scans to succeed.
#
# The server matches the *exact* name ``.socket.facts.json.br``, so we only compress
# files whose basename is exactly ``.socket.facts.json`` (a custom ``--reach-output-file``
# name would not be decompressed server-side, so it is left as a plain upload).
SOCKET_FACTS_FILENAME = ".socket.facts.json"
SOCKET_FACTS_BROTLI_FILENAME = ".socket.facts.json.br"
# Brotli quality (0-11); 5 is a good speed/ratio tradeoff for large JSON payloads.
SOCKET_FACTS_BROTLI_QUALITY = 5
# Largest brotli window (2**24 bytes); improves the ratio on large facts files.
SOCKET_FACTS_BROTLI_LGWIN = 24
# Stream the facts file in 1 MiB chunks so large files aren't held fully in memory.
SOCKET_FACTS_BROTLI_CHUNK_SIZE = 1024 * 1024

# Placeholder facts document (see empty_head_scan_file). A zero-byte file does not parse,
# and the API answers an unparseable facts file with the marker artifact below.
SOCKET_FACTS_EMPTY_DOCUMENT = '{"components": []}'

# Synthetic artifact the API adds when an uploaded ``.socket.facts.json`` could not be
# parsed. A diagnostic, not a dependency, so it is dropped from scan results and reported
# as a warning instead.
INVALID_FACTS_MARKER_TYPE = "generic"
INVALID_FACTS_MARKER_NAME = "invalid-socket-facts"

# Full application reachability finalize retry policy. The finalize call links the reachability
# scan to the full scan and can fail transiently (network/API blips); a few backoff retries make it robust.
TIER1_FINALIZE_MAX_ATTEMPTS = 3
TIER1_FINALIZE_BACKOFF_SECONDS = 1.0

# Full scan upload retry policy. An upload can fail transiently at the gateway/connection
# level (an HTTP 502/503/504/408, a dropped or reset connection, or a client-side timeout)
# without the server having created the scan; the SDK classifies those failures via
# APIFailure.is_transient_error() (socketdev>=3.3.0). In these failure modes no scan was
# created, so a retry does not duplicate one. (A duplicate is possible only if a gateway
# timeout races a request the server later completes; that is benign - the retried scan
# supersedes the orphaned one, same as running the CLI twice.)
#
# Each schedule entry is the wait before the next attempt once the current one fails (plus
# a little jitter so a fleet of CI jobs hitting the same failure doesn't retry in
# lock-step); the final None means the last attempt's failure is re-raised, not retried.
FULL_SCAN_UPLOAD_BACKOFF_SCHEDULE_SECONDS = (10.0, 30.0, None)
FULL_SCAN_UPLOAD_MAX_ATTEMPTS = len(FULL_SCAN_UPLOAD_BACKOFF_SCHEDULE_SECONDS)
FULL_SCAN_UPLOAD_BACKOFF_JITTER_SECONDS = 2.0

# Statuses that mean the request is too large to process. Scan metadata travels in the
# query string of the full-scan POST, while manifests travel in its multipart body. A
# 413 can refer to either part; 414 points to the URL, and some proxies report 431 when
# the encoded request target exceeds their header limit. None are transient.
REQUEST_TOO_LARGE_STATUS_CODES = (413, 414, 431)

# Diff-scan polling policy. The legacy scan comparison (fullscans.stream_diff) holds a
# single HTTP connection open, fully idle, while the backend computes the diff; network
# middleboxes with TCP idle timeouts (notably Azure NAT gateways, which default to
# 4 minutes) kill that connection with a RST, surfacing as an intermittent
# ConnectionResetError on large scans. The diff-scans flow instead creates a
# diff-scan resource and polls its cached endpoint with short bounded requests: the API
# answers 202 while the comparison is still computing and 200 with the result once it is
# ready, so no connection is ever idle long enough to be reaped.
#
# Each poll consumes 1 unit of API quota, so the interval backs off toward
# DIFF_SCAN_POLL_MAX_INTERVAL_SECONDS to stay quota-friendly on comparisons that take
# minutes to compute. The timeout is a backstop against a diff scan that never
# completes. On expiry the caller falls back to the legacy streaming comparison.
DIFF_SCAN_POLL_INITIAL_INTERVAL_SECONDS = 5.0
DIFF_SCAN_POLL_MAX_INTERVAL_SECONDS = 10.0
DIFF_SCAN_POLL_BACKOFF_MULTIPLIER = 1.5
DIFF_SCAN_POLL_TIMEOUT_SECONDS = 30 * 60.0

# Temp dirs holding placeholder facts files (see Core.empty_head_scan_file). Call sites unlink
# the file itself once the upload finishes; the now-empty directory is removed at process exit
# so a run that raises mid-scan doesn't leak one.
_PLACEHOLDER_FACTS_DIRS: list[str] = []


@atexit.register
def _cleanup_placeholder_facts_dirs() -> None:
    for placeholder_dir in _PLACEHOLDER_FACTS_DIRS:
        shutil.rmtree(placeholder_dir, ignore_errors=True)


def _humanize_alert_type(alert_type: str) -> str:
    """Convert a camelCase/PascalCase alert type into a Title-Cased label.

    Used as a last-resort fallback when the SDK does not have metadata for an
    alert type and there is no explicit override. Adjacent capitals are kept
    together so acronyms like 'SQL' survive ('SQLInjection' -> 'SQL Injection').
    """
    if not alert_type:
        return ""
    parts = _HUMANIZE_BOUNDARY.split(alert_type)
    return " ".join(part[:1].upper() + part[1:] for part in parts if part)


class ManifestPatterns(NamedTuple):
    """Manifest patterns prepared once per scan root, case-folded for matching.

    The first three fields are the authoritative matchers used by
    Core._matches_manifest_pattern. The candidate_* fields are a prefilter over
    basenames alone: a manifest-discovery walk visits every file in the repository
    but only a few hundred are manifests, so rejecting a name up front avoids
    building a relative path and running a path match for the rest. The prefilter's
    globs are pre-compiled into one alternation so the cost per rejected file stays
    flat as the API's pattern list grows.
    """

    literal_basenames: set[str]
    basename_globs: list[str]
    path_globs: list[str]
    candidate_basenames: set[str]
    candidate_basename_regex: Optional["re.Pattern"]

    @property
    def is_empty(self) -> bool:
        """True when every ecosystem was filtered out, so the walk can be skipped."""
        return not (self.literal_basenames or self.basename_globs or self.path_globs)


class Core:
    """Main class for interacting with Socket Security API and processing scan results."""

    ALERT_TYPE_TO_CAPABILITY: ClassVar[dict[str, str]] = {
        "envVars": "Environment Variables",
        "networkAccess": "Network Access",
        "filesystemAccess": "File System Access",
        "shellAccess": "Shell Access",
        "usesEval": "Uses Eval",
        "unsafe": "Unsafe",
    }

    config: SocketConfig
    sdk: socketdev
    cli_config: Optional["CliConfig"]

    def __init__(self, config: SocketConfig, sdk: socketdev, cli_config: Optional["CliConfig"] = None) -> None:
        """Initialize Core with configuration and SDK instance."""
        self.config = config
        self.sdk = sdk
        self.cli_config = cli_config
        self._supported_patterns: dict | None = None
        org_start_time = time.perf_counter()
        self.set_org_vars()
        log.info(f"Organization initialization completed in {time.perf_counter() - org_start_time:.2f}s")

    def set_org_vars(self) -> None:
        """Sets the main shared configuration variables for organization access."""
        org_id, org_slug = self.get_org_id_slug()

        self.config.org_id = org_id
        self.config.org_slug = org_slug

        base_path = f"orgs/{org_slug}"
        self.config.full_scan_path = f"{base_path}/full-scans"
        self.config.repository_path = f"{base_path}/repos"

    def get_org_id_slug(self) -> tuple[str, str]:
        """Gets the Org ID and Org Slug for the API Token."""
        response = self.sdk.org.get(use_types=True)
        organizations: dict[str, Organization] = response.get("organizations", {})

        if len(organizations) == 1:
            org_id = next(iter(organizations))
            return org_id, organizations[org_id]["slug"]
        return None, None

    def get_sbom_data(self, full_scan_id: str) -> dict[str, SocketArtifact]:
        """Returns SBOM artifacts for a full scan keyed by artifact ID."""
        response = self.sdk.fullscans.stream(self.config.org_slug, full_scan_id, use_types=True)
        if not response.success:
            # Raise instead of returning {} so a failed fetch surfaces as an
            # API error (exit code 3 by default) rather than empty reports.
            log.error(f"Failed to get SBOM data for full-scan {full_scan_id}")
            log.error(response.message)
            raise APIFailure(f"Failed to get SBOM data for full-scan {full_scan_id}: {response.message}")
        if not hasattr(response, "artifacts") or not response.artifacts:
            return {}
        artifacts = {
            artifact_id: artifact
            for artifact_id, artifact in response.artifacts.items()
            if not Core.is_invalid_facts_marker(artifact)
        }
        Core.warn_if_invalid_facts_marker(len(artifacts) != len(response.artifacts))
        return artifacts

    def get_sbom_data_list(self, artifacts_dict: dict[str, SocketArtifact]) -> list[SocketArtifact]:
        """Converts artifacts dictionary to a list."""
        return list(artifacts_dict.values())

    @staticmethod
    def is_invalid_facts_marker(artifact) -> bool:
        """True for the API's ``generic/invalid-socket-facts`` unparseable-facts marker.

        Treated as a package it becomes a blocking alert with an empty "Introduced by" and
        "Manifest File" that no developer can act on, so callers drop it and report the parse
        failure through ``warn_if_invalid_facts_marker`` instead.

        Matches any version; the API pins it to 1.0.0 but the version carries no meaning.

        Args:
            artifact: A ``SocketArtifact`` or diff artifact (anything with ``type``/``name``).

        Returns:
            True if the artifact is the marker rather than a real package.
        """
        return (
            getattr(artifact, "type", None) == INVALID_FACTS_MARKER_TYPE
            and getattr(artifact, "name", None) == INVALID_FACTS_MARKER_NAME
        )

    @staticmethod
    def warn_if_invalid_facts_marker(found: bool) -> None:
        """Log the parse failure that ``is_invalid_facts_marker`` stands for.

        Dropping the marker silently would hide a real, if non-blocking, problem: the scan ran
        without the reachability data it was supposed to carry.
        """
        if not found:
            return
        log.warning(
            "Socket could not parse the uploaded .socket.facts.json, so reachability facts "
            "were not applied to this scan. Ignoring the "
            f"{INVALID_FACTS_MARKER_TYPE}/{INVALID_FACTS_MARKER_NAME} marker returned for it; "
            "other scan results are unaffected."
        )

    def create_sbom_output(self, diff: Diff) -> dict:
        """Creates CycloneDX output for a given diff."""
        try:
            result = self.sdk.export.cdx_bom(self.config.org_slug, diff.id, use_types=True)
            if not result.success:
                log.error(f"Failed to get CycloneDX Output for full-scan {diff.id}")
                log.error(result.message)
                return {}

            result.pop("success", None)
            return result
        except Exception:
            log.error(f"Unable to get CycloneDX Output for {diff.id}")
            log.error(result.get("message", "No error message provided"))
            return {}

    @staticmethod
    def expand_brace_pattern(pattern: str) -> list[str]:
        """
        Recursively expands brace expressions (e.g., {a,b,c}) into separate patterns, supporting nested braces.
        """

        def recursive_expand(pat: str) -> list[str]:
            stack = []
            for i, c in enumerate(pat):
                if c == "{":
                    stack.append(i)
                elif c == "}" and stack:
                    start = stack.pop()
                    if not stack:
                        # Found the outermost pair
                        before = pat[:start]
                        after = pat[i + 1 :]
                        inner = pat[start + 1 : i]
                        # Split on commas not inside nested braces
                        options = []
                        depth = 0
                        last = 0
                        for j, ch in enumerate(inner):
                            if ch == "{":
                                depth += 1
                            elif ch == "}":
                                depth -= 1
                            elif ch == "," and depth == 0:
                                options.append(inner[last:j])
                                last = j + 1
                        options.append(inner[last:])
                        results = []
                        for opt in options:
                            expanded = before + opt + after
                            results.extend(recursive_expand(expanded))
                        return results
            return [pat]

        return recursive_expand(pattern)

    @staticmethod
    def is_excluded(file_path: str, excluded_dirs: set[str]) -> bool:
        parts = os.path.normpath(file_path).split(os.sep)
        return any(part in excluded_dirs for part in parts)

    @staticmethod
    def _exclude_glob_to_regex(pattern: str) -> str:
        """Translate a micromatch-style glob into an anchored regex string.

        Mirrors the Node CLI's --exclude-paths matcher (src/commands/scan/exclude-paths.mts):
        patterns are matched against scan-root-relative POSIX paths, case-sensitively, where
        ``*`` does NOT cross ``/`` and ``**`` DOES. Patterns are anchored at the scan root, so
        ``tests`` matches ``tests`` (not ``src/tests``); use ``**/tests`` to match at any depth.
        """
        i, n = 0, len(pattern)
        out = ["^"]
        while i < n:
            c = pattern[i]
            if c == "*":
                if i + 1 < n and pattern[i + 1] == "*":
                    if i + 2 < n and pattern[i + 2] == "/":
                        out.append("(?:[^/]+/)*")  # '**/' -> zero or more path segments
                        i += 3
                    else:
                        out.append(".*")  # '**' at end / before non-slash -> any, incl '/'
                        i += 2
                else:
                    out.append("[^/]*")  # '*' -> within a single path segment
                    i += 1
            elif c == "?":
                out.append("[^/]")
                i += 1
            else:
                out.append(re.escape(c))
                i += 1
        out.append("$")
        return "".join(out)

    @staticmethod
    def compile_exclude_paths(patterns: list[str] | None) -> list["re.Pattern"]:
        """Compile --exclude-paths globs into anchored regexes (compiled once per scan).

        Each pattern ``P`` is expanded the way Node feeds fast-glob's ``ignore``: ``P`` (a file-
        or dir-shaped exact match) plus ``P/**`` (its subtree), unless ``P`` already ends with
        ``/**``. Validation of the patterns happens earlier, in CliConfig.from_args.
        """
        compiled: list[re.Pattern] = []
        for raw in patterns or []:
            p = (raw or "").strip().replace("\\", "/").rstrip("/")
            if not p:
                continue
            globs = [p] if p.endswith("/**") else [p, f"{p}/**"]
            compiled.extend(re.compile(Core._exclude_glob_to_regex(g)) for g in globs)
        return compiled

    @staticmethod
    def path_matches_exclude_regexes(rel_path: str, regexes: list["re.Pattern"]) -> bool:
        rp = rel_path.replace(os.sep, "/").replace("\\", "/")
        return any(r.match(rp) for r in regexes)

    @staticmethod
    def matches_exclude_paths(file_path: str, base_path: str, patterns: list[str]) -> bool:
        """Convenience matcher (compiles patterns per call); used in tests/ad-hoc checks."""
        rel_path = os.path.relpath(file_path, base_path).replace(os.sep, "/")
        return Core.path_matches_exclude_regexes(rel_path, Core.compile_exclude_paths(patterns))

    def save_submitted_files_list(self, files: list[str], output_path: str) -> None:
        """
        Save the list of submitted file names to a JSON file for debugging.

        Args:
            files: List of file paths that were submitted for scanning
            output_path: Path where to save the JSON file
        """
        try:
            # Calculate total size of all files
            total_size_bytes = 0
            valid_files = []

            for file_path in files:
                try:
                    if os.path.exists(file_path) and os.path.isfile(file_path):
                        file_size = os.path.getsize(file_path)
                        total_size_bytes += file_size
                        valid_files.append(file_path)
                    else:
                        log.warning(f"File not found or not accessible: {file_path}")
                        valid_files.append(file_path)  # Still include in list for debugging
                except OSError as e:
                    log.warning(f"Error accessing file {file_path}: {e}")
                    valid_files.append(file_path)  # Still include in list for debugging

            # Convert bytes to human-readable format
            def format_bytes(bytes_value):
                """Convert bytes to human readable format"""
                for unit in ["B", "KB", "MB", "GB"]:
                    if bytes_value < 1024.0:
                        return f"{bytes_value:.2f} {unit}"
                    bytes_value /= 1024.0
                return f"{bytes_value:.2f} TB"

            file_data = {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                "total_files": len(valid_files),
                "total_size_bytes": total_size_bytes,
                "total_size_human": format_bytes(total_size_bytes),
                "files": sorted(valid_files),
            }

            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(file_data, f, indent=2, ensure_ascii=False)

            log.info(
                f"Saved list of {len(valid_files)} submitted files ({file_data['total_size_human']}) to: {output_path}"
            )

        except Exception as e:
            log.error(f"Failed to save submitted files list to {output_path}: {e}")

    def save_manifest_tar(self, files: list[str], output_path: str, base_dir: str) -> None:
        """
        Save all manifest files to a compressed tar.gz archive with original directory structure.

        Args:
            files: List of file paths to include in the archive
            output_path: Path where to save the tar.gz file
            base_dir: Base directory to preserve relative structure
        """
        try:
            # Normalize base directory
            base_dir = os.path.abspath(base_dir)
            if not base_dir.endswith(os.sep):
                base_dir += os.sep

            log.info(f"Creating manifest tar.gz file: {output_path}")
            log.debug(f"Base directory: {base_dir}")

            with tarfile.open(output_path, "w:gz") as tar:
                for file_path in files:
                    if not os.path.exists(file_path):
                        log.warning(f"File not found, skipping: {file_path}")
                        continue

                    # Calculate relative path within the base directory
                    abs_file_path = os.path.abspath(file_path)
                    if abs_file_path.startswith(base_dir):
                        # File is within base directory - use relative path
                        arcname = os.path.relpath(abs_file_path, base_dir)
                    else:
                        # File is outside base directory - use just the filename
                        arcname = os.path.basename(abs_file_path)
                        log.warning(f"File outside base dir, using basename: {file_path} -> {arcname}")

                    # Normalize archive name to use forward slashes
                    arcname = arcname.replace(os.sep, "/")

                    log.debug(f"Adding to tar: {file_path} -> {arcname}")
                    tar.add(file_path, arcname=arcname)

            # Get tar file size for logging
            tar_size = os.path.getsize(output_path)

            def format_bytes(bytes_value):
                """Convert bytes to human readable format"""
                for unit in ["B", "KB", "MB", "GB"]:
                    if bytes_value < 1024.0:
                        return f"{bytes_value:.2f} {unit}"
                    bytes_value /= 1024.0
                return f"{bytes_value:.2f} TB"

            tar_size_human = format_bytes(tar_size)
            log.info(
                f"Successfully created tar.gz with {len(files)} files ({tar_size_human}, {tar_size:,} bytes): {output_path}"
            )

        except Exception as e:
            log.error(f"Failed to save manifest tar.gz to {output_path}: {e}")

    @staticmethod
    def _prepare_manifest_patterns(
        patterns: dict, ecosystems: list[str] | None, excluded_ecosystems: list[str]
    ) -> "ManifestPatterns":
        """Prepare case-folded manifest patterns for a single filesystem walk.

        Literal basenames are kept in a set for the common fast path. Basename
        globs and path-shaped globs are kept separately so the latter retain
        pathlib's path-segment-aware matching behavior. The candidate basename
        collections are derived here so the walker can reject a file on its name
        alone; see ManifestPatterns.
        """
        included_ecosystems = set(ecosystems) if ecosystems is not None else None
        excluded = set(excluded_ecosystems)
        literal_basenames: set[str] = set()
        basename_globs: set[str] = set()
        path_globs: set[str] = set()

        for ecosystem, ecosystem_patterns in patterns.items():
            if included_ecosystems is not None and ecosystem not in included_ecosystems:
                continue
            if ecosystem in excluded:
                continue
            log.debug(f"Scanning ecosystem: {ecosystem}")
            for details in ecosystem_patterns.values():
                original_pattern = details["pattern"]
                for expanded in Core.expand_brace_pattern(original_pattern):
                    normalized = expanded.replace("\\", "/").casefold()
                    if "/" in normalized:
                        path_globs.add(normalized)
                    elif any(character in normalized for character in "*?["):
                        basename_globs.add(normalized)
                    else:
                        literal_basenames.add(normalized)

        # PurePath.match compares pattern segments right to left, so a path-shaped glob
        # can only match a file whose basename matches the glob's final segment. Folding
        # those final segments into the basename prefilter lets the walk skip the path
        # match for everything else. A trailing "/" is directory-only under the legacy
        # rglob behavior, so its empty final segment intentionally admits no files.
        candidate_basenames = set(literal_basenames)
        candidate_basename_globs = set(basename_globs)
        for pattern in path_globs:
            final_segment = pattern.rsplit("/", 1)[-1]
            if any(character in final_segment for character in "*?["):
                candidate_basename_globs.add(final_segment)
            else:
                candidate_basenames.add(final_segment)

        return ManifestPatterns(
            literal_basenames=literal_basenames,
            basename_globs=sorted(basename_globs),
            path_globs=sorted(path_globs),
            candidate_basenames=candidate_basenames,
            candidate_basename_regex=Core._compile_basename_globs(candidate_basename_globs),
        )

    @staticmethod
    def _compile_basename_globs(globs: set[str]) -> Optional["re.Pattern"]:
        """Compile basename globs into a single alternation, or None if there are none.

        fnmatch.translate anchors the tail with ``\\Z`` and re.match anchors the head,
        so each alternative matches exactly what fnmatch.fnmatchcase would.
        """
        if not globs:
            return None
        return re.compile("|".join(f"(?:{fnmatch.translate(glob)})" for glob in sorted(globs)))

    @staticmethod
    def _basename_could_match(normalized_name: str, patterns: "ManifestPatterns") -> bool:
        """Cheap prefilter: could a file with this basename match any manifest pattern?

        False is authoritative; True still has to be confirmed by
        _matches_manifest_pattern against the scan-root-relative path.
        """
        if normalized_name in patterns.candidate_basenames:
            return True
        return (
            patterns.candidate_basename_regex is not None
            and patterns.candidate_basename_regex.match(normalized_name) is not None
        )

    @staticmethod
    def _matches_manifest_pattern(relative_path: str, patterns: "ManifestPatterns") -> bool:
        """Return whether a scan-root-relative path matches a manifest pattern."""
        normalized_path = relative_path.replace("\\", "/").casefold()
        basename = normalized_path.rsplit("/", 1)[-1]
        if basename in patterns.literal_basenames:
            return True
        if any(fnmatch.fnmatchcase(basename, pattern) for pattern in patterns.basename_globs):
            return True
        if not patterns.path_globs:
            return False

        candidate = PurePath(normalized_path)
        return any(candidate.match(pattern) for pattern in patterns.path_globs)

    @staticmethod
    def _matches_excluded_directory(directory_name: str, excluded_dirs: set[str]) -> bool:
        """Match configured directory exclusions, including entries such as ``*.egg-info``."""
        return any(fnmatch.fnmatchcase(directory_name, pattern) for pattern in excluded_dirs)

    def find_files(self, path: str, ecosystems: list[str] | None = None) -> list[str]:  # noqa: C901
        """
        Finds supported manifest files in the given path.

        Args:
            path: Path to search for manifest files.
            ecosystems: Optional list of ecosystems to include. If None, all ecosystems are included.

        Returns:
            List of found manifest file paths.
        """
        log.debug("Starting manifest discovery")
        start_time = time.perf_counter()
        files: set[str] = set()

        # Unified --exclude-paths: filter discovered manifests by the same paths/globs that are
        # forwarded to coana's --exclude-dirs. Only consulted when the user supplied the flag.
        # Patterns are anchored to `path` (the scan root this pass walks), matching coana's
        # target and the Node CLI's fast-glob cwd. NOTE: when scanning multiple --sub-path
        # targets, find_files runs once per sub-path, so a pattern like `tests` anchors to each
        # sub-path independently (Node anchors all patterns to a single scan-root cwd). This only
        # differs for the multi-target full-scan + --exclude-paths combo; the reach flow is
        # single-target, so it matches Node there.
        exclude_paths = getattr(self.cli_config, "exclude_paths", None) if self.cli_config else None
        exclude_regexes = Core.compile_exclude_paths(exclude_paths) if exclude_paths else []

        patterns = self.get_supported_patterns()
        manifest_patterns = self._prepare_manifest_patterns(
            patterns,
            ecosystems,
            self.config.excluded_ecosystems,
        )

        if manifest_patterns.is_empty:
            elapsed = time.perf_counter() - start_time
            log.info(
                "Manifest discovery completed in "
                f"{elapsed:.2f}s: root={os.path.abspath(path)}, "
                "directories_visited=0, directories_pruned=0, "
                "files_visited=0, manifests_found=0"
            )
            log.info("Total files found: 0")
            return []

        directories_visited = 0
        directories_pruned = 0
        files_visited = 0
        excluded_dirs = set(self.config.excluded_dirs)

        def handle_walk_error(error: OSError) -> None:
            log.debug(f"Unable to inspect path during manifest discovery: {error}")

        for current_root, directory_names, file_names in os.walk(
            path,
            topdown=True,
            followlinks=False,
            onerror=handle_walk_error,
        ):
            directories_visited += 1

            kept_directories = []
            for directory_name in directory_names:
                if directory_name == ".git" or Core._matches_excluded_directory(
                    directory_name,
                    excluded_dirs,
                ):
                    directories_pruned += 1
                    continue
                # Only --exclude-paths needs a scan-root-relative path, so build one
                # lazily rather than for every directory in the repository.
                if exclude_regexes:
                    relative_directory = os.path.relpath(
                        os.path.join(current_root, directory_name),
                        path,
                    )
                    if Core.path_matches_exclude_regexes(relative_directory, exclude_regexes):
                        directories_pruned += 1
                        continue
                kept_directories.append(directory_name)
            directory_names[:] = kept_directories

            files_visited += len(file_names)
            for file_name in file_names:
                # Reject on the basename first: os.walk already hands us the name, so
                # non-manifests cost one set lookup instead of a relative path plus a
                # path match. Exclusions are then only evaluated for real candidates.
                if not Core._basename_could_match(file_name.casefold(), manifest_patterns):
                    continue
                file_path = os.path.join(current_root, file_name)
                relative_path = os.path.relpath(file_path, path)
                if not Core._matches_manifest_pattern(relative_path, manifest_patterns):
                    continue
                if exclude_regexes and Core.path_matches_exclude_regexes(
                    relative_path,
                    exclude_regexes,
                ):
                    continue
                if os.path.isfile(file_path):
                    files.add(file_path.replace("\\", "/"))

        file_list = sorted(files)
        file_count = len(file_list)
        elapsed = time.perf_counter() - start_time
        log.info(
            "Manifest discovery completed in "
            f"{elapsed:.2f}s: root={os.path.abspath(path)}, "
            f"directories_visited={directories_visited}, "
            f"directories_pruned={directories_pruned}, "
            f"files_visited={files_visited}, manifests_found={file_count}"
        )
        # Retain the established count-only message for log consumers while they
        # transition to the stage-level timing above.
        log.info(f"Total files found: {file_count}")

        # Check if the number of manifest files might exceed ulimit -n
        ulimit_check = check_file_count_against_ulimit(file_count)
        if ulimit_check["can_check"]:
            if ulimit_check["would_exceed"]:
                log.debug(
                    f"Found {file_count} manifest files, which may exceed the file descriptor limit (ulimit -n = {ulimit_check['soft_limit']})"
                )
                log.debug(
                    f"Available file descriptors: {ulimit_check['available_fds']} (after {ulimit_check['buffer_size']} buffer)"
                )
                log.debug(f"Recommendation: {ulimit_check['recommendation']}")
                log.debug("This may cause 'Too many open files' errors during processing")
            else:
                log.debug(f"File count ({file_count}) is within file descriptor limit ({ulimit_check['soft_limit']})")
        else:
            log.debug(f"Could not check file descriptor limit: {ulimit_check.get('error', 'Unknown error')}")

        return file_list

    def find_sbom_files(self, path: str) -> list[str]:
        """
        Finds only pre-generated SBOM files (CDX and SPDX) in the given path.

        This is used with --reach-use-only-pregenerated-sboms to find only
        pre-computed CycloneDX and SPDX manifest files.

        Args:
            path: Path to search for SBOM files.

        Returns:
            List of found CDX and SPDX file paths.
        """
        log.debug("Starting Find SBOM Files (CDX and SPDX only)")
        sbom_ecosystems = ["cdx", "spdx"]
        return self.find_files(path, ecosystems=sbom_ecosystems)

    def get_supported_patterns(self) -> dict:
        """
        Gets supported file patterns from the Socket API.

        Returns:
            Dictionary of supported file patterns with 'general' key removed
        """
        cached_patterns = getattr(self, "_supported_patterns", None)
        if cached_patterns is not None:
            log.debug("Using cached supported manifest patterns")
            return cached_patterns

        start_time = time.perf_counter()
        response = self.sdk.report.supported()
        source = "api"
        if not response:
            log.error("Failed to get supported patterns from API")
            response = socket_globs
            source = "local-fallback"

        # Do not mutate the SDK response, which may be shared by its own cache.
        patterns = {
            ecosystem: ecosystem_patterns
            for ecosystem, ecosystem_patterns in response.items()
            if ecosystem != "general"
        }
        # Only cache a successful lookup. The local fallback covers far fewer ecosystems
        # than the API, so one transient failure must not pin the rest of the run to it —
        # has_manifest_files() runs before find_files() and would poison the cache.
        if source == "api":
            self._supported_patterns = patterns
        elapsed = time.perf_counter() - start_time
        log.info(f"Supported manifest patterns loaded in {elapsed:.2f}s: source={source}, ecosystems={len(patterns)}")
        return patterns

    def has_manifest_files(self, files: list) -> bool:
        """
        Checks if any files in the list are supported manifest files.

        Args:
            files: List of file paths to check

        Returns:
            True if any files match manifest patterns, False otherwise
        """
        # Get supported patterns
        try:
            patterns = self.get_supported_patterns()
        except Exception as e:
            log.error(f"Error getting supported patterns from API: {e}")
            log.warning("Falling back to local patterns")
            from .utils import socket_globs as fallback_patterns

            patterns = fallback_patterns

        # Normalize all file paths for matching
        norm_files = [f.replace("\\", "/").lstrip("./") for f in files]

        for ecosystem in patterns:
            ecosystem_patterns = patterns[ecosystem]
            for file_name in ecosystem_patterns:
                pattern_str = ecosystem_patterns[file_name]["pattern"]
                # Expand brace patterns for each manifest pattern
                expanded_patterns = Core.expand_brace_pattern(pattern_str)
                for exp_pat in expanded_patterns:
                    for file in norm_files:
                        # Match the pattern as-is first (handles root-level files
                        # like "package.json" matching pattern "package.json")
                        if PurePath(file).match(exp_pat):
                            return True
                        # Also try with **/ prefix to match files in subdirectories
                        # (e.g. "src/requirements.txt" matching "*requirements.txt")
                        if "/" not in exp_pat and PurePath(file).match(f"**/{exp_pat}"):
                            return True
        return False

    def check_file_count_limit(self, file_count: int) -> dict:
        """
        Check if the given file count would exceed the system's file descriptor limit.

        Args:
            file_count: Number of files to check

        Returns:
            Dictionary with check results including recommendations
        """
        return check_file_count_against_ulimit(file_count)

    @staticmethod
    def to_case_insensitive_regex(input_string: str) -> str:
        """
        Converts a string into a case-insensitive regex pattern.

        Args:
            input_string: String to convert

        Returns:
            Case-insensitive regex pattern

        Example:
            "pipfile" -> "[Pp][Ii][Pp][Ff][Ii][Ll][Ee]"
        """
        return "".join(f"[{char.lower()}{char.upper()}]" if char.isalpha() else char for char in input_string)

    @staticmethod
    def empty_head_scan_file() -> list[str]:
        """
        Creates a temporary placeholder manifest for scans with no manifest files.

        Used for baseline scans when a repository has no head scan yet, and for the new scan
        when no supported manifest files were found. The API rejects unsupported filenames, so
        the placeholder must be named ``.socket.facts.json`` - which means it must also parse
        as a facts document. A zero-byte file does not, and the API answers that by adding a
        blocking ``generic/invalid-socket-facts@1.0.0`` artifact to the scan.

        Each call gets its own temp directory. The path used to be a fixed
        ``$TMPDIR/.socket.facts.json``, so two runs sharing a temp dir could delete or
        truncate each other's placeholder mid-upload.

        Returns:
            List containing path to a temporary placeholder facts file
        """
        # Own directory per call so concurrent runs can't clobber each other's placeholder;
        # the basename must stay exactly SOCKET_FACTS_FILENAME to pass the API's validator.
        temp_dir = tempfile.mkdtemp(prefix="socket_baseline_")
        _PLACEHOLDER_FACTS_DIRS.append(temp_dir)
        temp_path = os.path.join(temp_dir, SOCKET_FACTS_FILENAME)

        with open(temp_path, "w") as f:
            f.write(SOCKET_FACTS_EMPTY_DOCUMENT)

        log.debug(f"Created temporary placeholder facts file for baseline scan: {temp_path}")
        return [temp_path]

    def finalize_tier1_scan(self, full_scan_id: str, facts_file_path: str) -> bool:
        """
        Finalize a full application reachability scan by associating it with a full scan.

        This function reads the tier1ReachabilityScanId from the facts file and
        calls the SDK to link it with the specified full scan.

        Linking the reachability scan to the full scan helps the Socket team debug potential issues.

        Args:
            full_scan_id: The ID of the full scan to associate with the reachability scan
            facts_file_path: Path to the .socket.facts.json file containing the tier1ReachabilityScanId

        Returns:
            True if successful, False otherwise
        """
        log.debug(f"Finalizing full application reachability scan for full scan {full_scan_id}")

        # Read the tier1ReachabilityScanId from the facts file
        try:
            if not os.path.exists(facts_file_path):
                log.debug(f"Facts file not found: {facts_file_path}")
                return False

            with open(facts_file_path) as f:
                facts = json.load(f)

            tier1_scan_id = facts.get("tier1ReachabilityScanId")
            if not tier1_scan_id:
                log.debug(f"No tier1ReachabilityScanId found in {facts_file_path}")
                return False

            tier1_scan_id = tier1_scan_id.strip()
            log.debug(f"Found tier1ReachabilityScanId: {tier1_scan_id}")

        except (OSError, json.JSONDecodeError) as e:
            log.debug(f"Failed to read tier1ReachabilityScanId from {facts_file_path}: {e}")
            return False

        # Call the SDK to finalize the full application reachability scan, retrying transient failures with backoff.
        last_error: Exception | None = None
        for attempt in range(1, TIER1_FINALIZE_MAX_ATTEMPTS + 1):
            try:
                success = self.sdk.fullscans.finalize_tier1(
                    full_scan_id=full_scan_id,
                    tier1_reachability_scan_id=tier1_scan_id,
                )

                if success:
                    log.debug(
                        f"Successfully finalized full application reachability scan {tier1_scan_id} for full scan {full_scan_id}"
                    )
                    return True

                log.debug(
                    f"finalize_tier1 returned a falsy result for scan {tier1_scan_id} "
                    f"(attempt {attempt}/{TIER1_FINALIZE_MAX_ATTEMPTS})"
                )
            except Exception as e:
                last_error = e
                log.debug(
                    f"Unable to finalize full application reachability scan (attempt {attempt}/{TIER1_FINALIZE_MAX_ATTEMPTS}): {e}"
                )

            if attempt < TIER1_FINALIZE_MAX_ATTEMPTS:
                time.sleep(TIER1_FINALIZE_BACKOFF_SECONDS * (2 ** (attempt - 1)))

        if last_error is not None:
            log.debug(
                f"Giving up finalizing full application reachability scan {tier1_scan_id} after "
                f"{TIER1_FINALIZE_MAX_ATTEMPTS} attempts: {last_error}"
            )
        else:
            log.debug(
                f"Giving up finalizing full application reachability scan {tier1_scan_id} after "
                f"{TIER1_FINALIZE_MAX_ATTEMPTS} attempts"
            )
        return False

    @staticmethod
    def _compress_facts_file(source_path: str) -> str:
        """Brotli-compress a ``.socket.facts.json`` file to a sibling ``.socket.facts.json.br``.

        The source is streamed in chunks so a large facts file (hundreds of MB) never has
        to be held in memory at once. The compressed file is written next to the source so
        that the multipart key the SDK derives keeps the same directory prefix, only with a
        ``.br`` basename. Any existing ``.socket.facts.json.br`` sibling is overwritten, and a
        partially-written output is removed if compression fails part-way through (e.g. the
        disk fills up mid-stream) so no orphaned ``.br`` is left in the target directory.

        Args:
            source_path: Path to the plain ``.socket.facts.json`` file.

        Returns:
            Path to the compressed sibling file.
        """
        # Imported lazily so the dependency is only needed when actually uploading a facts
        # file. brotlicffi is the API-compatible fallback used on PyPy / non-CPython runtimes.
        try:
            import brotli
        except ImportError:
            import brotlicffi as brotli

        target_path = os.path.join(os.path.dirname(source_path), SOCKET_FACTS_BROTLI_FILENAME)
        compressor = brotli.Compressor(
            quality=SOCKET_FACTS_BROTLI_QUALITY,
            lgwin=SOCKET_FACTS_BROTLI_LGWIN,
        )
        try:
            with open(source_path, "rb") as src, open(target_path, "wb") as dst:
                while True:
                    chunk = src.read(SOCKET_FACTS_BROTLI_CHUNK_SIZE)
                    if not chunk:
                        break
                    compressed = compressor.process(chunk)
                    if compressed:
                        dst.write(compressed)
                dst.write(compressor.finish())
        except BaseException:
            # Don't leave a half-written .br behind for the caller to miss (it only tracks
            # the path for cleanup once this returns). Remove it, then re-raise so the caller
            # falls back to uploading the plain file.
            with contextlib.suppress(OSError):
                os.unlink(target_path)
            raise
        return target_path

    def _compress_facts_files_for_upload(self, files: list[str]) -> tuple[list[str], list[str]]:
        """Replace any ``.socket.facts.json`` upload entry with a brotli-compressed ``.br`` sibling.

        The Socket full-scan endpoint transparently decompresses a multipart part named
        exactly ``.socket.facts.json.br``, so compressing here keeps a large facts file under
        the server's per-file size cap without changing the stored result. Files whose
        basename is not exactly ``.socket.facts.json`` are left untouched (the server only
        matches that exact name), as are zero-byte files.

        Compression never blocks an upload: if it fails for any reason (missing optional
        ``brotli`` dependency, unwritable directory, etc.) the original plain file is used.

        Args:
            files: The list of file paths about to be uploaded.

        Returns:
            ``(upload_files, temp_paths)`` where ``upload_files`` is the possibly-rewritten
            list to upload and ``temp_paths`` are compressed files the caller must delete
            once the upload completes.
        """
        upload_files: list[str] = []
        temp_paths: list[str] = []
        for file_path in files:
            try:
                if (
                    os.path.basename(file_path) == SOCKET_FACTS_FILENAME
                    and os.path.isfile(file_path)
                    and os.path.getsize(file_path) > 0
                ):
                    compressed_path = self._compress_facts_file(file_path)
                    log.debug(
                        f"Brotli-compressed {file_path} for upload: "
                        f"{os.path.getsize(file_path)} -> {os.path.getsize(compressed_path)} bytes "
                        f"(uploading as {SOCKET_FACTS_BROTLI_FILENAME})"
                    )
                    upload_files.append(compressed_path)
                    temp_paths.append(compressed_path)
                    continue
            except Exception as e:
                # Never let compression break an upload: fall back to the plain file.
                log.warning(f"Failed to brotli-compress facts file {file_path}, uploading uncompressed: {e}")
            upload_files.append(file_path)
        return upload_files, temp_paths

    def create_full_scan(
        self, files: list[str], params: FullScanParams, base_paths: list[str] | None = None
    ) -> FullScan:
        """
        Creates a new full scan via the Socket API.

        Args:
            files: List of file paths to scan
            params: Parameters for the full scan
            base_paths: List of base paths for the scan (optional)

        Returns:
            FullScan object with scan results
        """
        log.info("Creating new full scan")
        create_full_start = time.time()

        # Brotli-compress the reachability facts file (if present) so it is uploaded as a
        # `.socket.facts.json.br` part. The API decompresses it server-side, keeping a large
        # facts file under the per-file upload size cap. See _compress_facts_files_for_upload.
        upload_files, compressed_temp_files = self._compress_facts_files_for_upload(files)
        try:
            # Retry transient gateway/timeout failures (502/503/504/408, dropped connections,
            # timeouts) with increasing waits. In these failure modes the server never finished
            # reading the request body, so no scan was created and a retry does not duplicate
            # one (see the retry-policy comment above FULL_SCAN_UPLOAD_BACKOFF_SCHEDULE_SECONDS).
            # fullscans.post() rebuilds its lazy file loaders from the plain paths in
            # upload_files on every call, so simply calling it again per attempt is safe. The
            # loop must stay inside this try so the temp .br files (cleaned up in the finally
            # below) outlive every attempt.
            for attempt, backoff_seconds in enumerate(FULL_SCAN_UPLOAD_BACKOFF_SCHEDULE_SECONDS, start=1):
                try:
                    res = self.sdk.fullscans.post(
                        upload_files,
                        params,
                        use_types=True,
                        use_lazy_loading=True,
                        max_open_files=50,
                        base_paths=base_paths,
                    )
                    break
                except APIFailure as error:
                    if error.status_code in REQUEST_TOO_LARGE_STATUS_CODES:
                        if error.status_code == 413:
                            guidance = (
                                "The response does not distinguish between an oversized multipart "
                                "upload and oversized scan metadata in the request URL. Reduce the "
                                "uploaded scan inputs, or pass a shorter --commit-message."
                            )
                        else:
                            guidance = (
                                "Scan metadata is sent in the request URL. Pass a shorter "
                                "--commit-message or shorten other scan metadata."
                            )
                        raise APIFailure(
                            f"Full scan request rejected as too large (HTTP {error.status_code}). {guidance}\n{error}",
                            status_code=error.status_code,
                        ) from error
                    if backoff_seconds is None or not error.is_transient_error():
                        raise
                    wait_seconds = backoff_seconds + random.uniform(  # noqa: S311
                        0, FULL_SCAN_UPLOAD_BACKOFF_JITTER_SECONDS
                    )
                    # SDK error messages can span many lines (path + response headers); the
                    # first line carries the status, which is all the warning needs.
                    error_summary = str(error).strip().splitlines()[0] if str(error).strip() else ""
                    log.warning(
                        f"Full scan upload failed with {type(error).__name__}({error_summary}), "
                        f"retrying in {wait_seconds:.0f}s "
                        f"(attempt {attempt + 1}/{FULL_SCAN_UPLOAD_MAX_ATTEMPTS})"
                    )
                    time.sleep(wait_seconds)
        finally:
            for temp_file in compressed_temp_files:
                try:
                    os.unlink(temp_file)
                    log.debug(f"Cleaned up temporary compressed facts file: {temp_file}")
                except OSError as cleanup_error:
                    log.debug(f"Failed to clean up temporary compressed facts file {temp_file}: {cleanup_error}")
        if not res.success:
            log.error(f"Error creating full scan: {res.message}, status: {res.status}")
            raise Exception(f"Error creating full scan: {res.message}, status: {res.status}")

        full_scan = FullScan(**asdict(res.data))
        create_full_end = time.time()
        total_time = create_full_end - create_full_start
        log.debug(f"New Full Scan created in {total_time:.2f} seconds")

        # Finalize full application reachability scan if reachability analysis was enabled
        if self.cli_config and self.cli_config.reach:
            facts_file_path = os.path.join(self.cli_config.target_path or ".", self.cli_config.reach_output_file)
            log.debug(
                f"Reachability analysis enabled, finalizing full application reachability scan for full scan {full_scan.id}"
            )
            try:
                success = self.finalize_tier1_scan(full_scan.id, facts_file_path)
                if success:
                    log.debug(f"Successfully finalized full application reachability scan for full scan {full_scan.id}")
                else:
                    log.debug(f"Failed to finalize full application reachability scan for full scan {full_scan.id}")
            except Exception as e:
                log.warning(f"Error finalizing full application reachability scan for full scan {full_scan.id}: {e}")

        return full_scan

    @staticmethod
    def _log_scan_configuration(
        paths: list[str],
        params: FullScanParams,
        files: list[str],
        manifest_source: str,
        base_paths: list[str] | None = None,
    ) -> None:
        """Log aggregate scan inputs without exposing submitted manifest paths."""
        base_path = base_paths[0] if base_paths else (paths[0] if paths else ".")
        absolute_base_path = os.path.abspath(base_path)
        relative_roots = [
            os.path.relpath(os.path.abspath(path), absolute_base_path).replace("\\", "/") for path in paths
        ] or ["."]
        log.info(
            "Scan configuration: "
            f"repo={json.dumps(getattr(params, 'repo', None), default=str)} "
            f"workspace={json.dumps(getattr(params, 'workspace', None), default=str)} "
            f"scan_type={json.dumps(getattr(params, 'scan_type', None), default=str)} "
            f"roots={json.dumps(relative_roots, separators=(',', ':'))} "
            f"manifests={len(files)} manifest_source={manifest_source}"
        )

    def create_full_scan_with_report_url(  # noqa: C901
        self,
        paths: list[str],
        params: FullScanParams,
        no_change: bool = False,
        save_files_list_path: str | None = None,
        save_manifest_tar_path: str | None = None,
        base_paths: list[str] | None = None,
        explicit_files: list[str] | None = None,
    ) -> Diff:
        """Create a new full scan and return with html_report_url.

        Args:
            paths: List of paths to look for manifest files
            params: Query params for the Full Scan endpoint
            no_change: If True, return empty result
            save_files_list_path: Optional path to save submitted files list for debugging
            save_manifest_tar_path: Optional path to save manifest files tar.gz archive
            base_paths: List of base paths for the scan (optional)
            explicit_files: Optional list of explicit files to use instead of discovering files

        Returns:
            Dict with full scan data including html_report_url
        """
        log.debug(f"starting create_full_scan_with_report_url with no_change: {no_change}")
        diff = Diff(id="NO_SCAN_RAN", report_url="", diff_url="")
        if no_change:
            return diff

        # Use explicit files if provided, otherwise find manifest files from all paths
        if explicit_files is not None:
            all_files = explicit_files
            log.debug(f"Using {len(all_files)} explicit files instead of discovering files")
        else:
            all_files = []
            for path in paths:
                files = self.find_files(path)
                all_files.extend(files)

        self._log_scan_configuration(
            paths,
            params,
            all_files,
            manifest_source="provided" if explicit_files is not None else "discovered",
            base_paths=base_paths,
        )

        # Save submitted files list if requested
        if save_files_list_path and all_files:
            self.save_submitted_files_list(all_files, save_files_list_path)

        # Save manifest tar.gz if requested (use first path as base)
        if save_manifest_tar_path and all_files and paths:
            self.save_manifest_tar(all_files, save_manifest_tar_path, paths[0])

        # If no supported files found, create empty scan
        if not all_files:
            log.info("No supported manifest files found - creating empty scan")
            empty_files = Core.empty_head_scan_file()
            try:
                # Create new scan
                new_scan_start = time.time()
                new_full_scan = self.create_full_scan(empty_files, params, base_paths=base_paths)
                new_scan_end = time.time()
                log.info(f"Total time to create empty full scan: {new_scan_end - new_scan_start:.2f}")

                # Clean up the temporary empty file
                for temp_file in empty_files:
                    try:
                        os.unlink(temp_file)
                        log.debug(f"Cleaned up temporary file: {temp_file}")
                    except OSError as e:
                        log.warning(f"Failed to clean up temporary file {temp_file}: {e}")
            except Exception:
                # Clean up temp files even if scan creation fails
                for temp_file in empty_files:
                    with contextlib.suppress(OSError):
                        os.unlink(temp_file)
                raise
        else:
            try:
                # Create new scan
                new_scan_start = time.time()
                new_full_scan = self.create_full_scan(all_files, params, base_paths=base_paths)
                new_scan_end = time.time()
                log.info(f"Total time to create new full scan: {new_scan_end - new_scan_start:.2f}")
            except APIFailure as e:
                log.error(f"Failed to create full scan: {e}")
                raise

        # Construct report URL
        diff.old_scan_url = None
        diff.new_scan_url = normalize_report_url(getattr(new_full_scan, "html_report_url", None))
        diff.report_url = diff.new_scan_url
        diff.diff_url = diff.report_url
        diff.set_scan_ids(new_full_scan.id)
        diff.is_full_scan = True

        needs_alerts = self.cli_config is not None and (
            self.cli_config.enable_gitlab_security or self.cli_config.enable_json or self.cli_config.enable_sarif
        )
        # --generate-license (and --legal-format fossa, which it gates) enumerates
        # diff.packages rather than the alert list, so a full scan has to carry the
        # package map even when no alert-bearing output format is enabled. Without
        # this, an SCM branch pipeline writes an attribution file with zero packages.
        # Keep in sync with _requires_unchanged_artifacts, which lists the same
        # consumers for the comparison path.
        needs_license_artifacts = self.cli_config is not None and self.cli_config.generate_license

        if needs_alerts or needs_license_artifacts:
            log.info("Output format requires SBOM data, fetching it for the full scan")
            sbom_start = time.time()
            sbom_artifacts_dict = self.get_sbom_data(new_full_scan.id)
            sbom_artifacts = self.get_sbom_data_list(sbom_artifacts_dict)
            packages = self._create_packages_dict_without_license_text(sbom_artifacts)
            if needs_license_artifacts:
                packages = self._add_license_details(packages)
            diff.packages = packages

            if needs_alerts:
                all_alerts_collection: dict[str, list[Issue]] = {}
                for package in packages.values():
                    self.add_package_alerts_to_collection(
                        package=package, alerts_collection=all_alerts_collection, packages=packages
                    )

                findings = Core._consolidate_reportable_alerts(
                    alert for alerts in all_alerts_collection.values() for alert in alerts
                )
                diff.new_alerts = list(findings.values())
                diff.alerts_fetched = True

            sbom_end = time.time()
            log.info(
                f"Fetched {len(packages)} packages and {len(diff.new_alerts)} alerts in {sbom_end - sbom_start:.2f}s"
            )
        else:
            diff.packages = {}

        return diff

    def _add_license_details(self, packages: dict[str, Package]) -> dict[str, Package]:
        """Populate licenseAttrib/licenseDetails on a full scan's package map.

        get_license_text_via_purl keys off ``ecosystem/name@version`` because that is
        what the PURL endpoint echoes back, while a full scan's package map is keyed
        by artifact id. Build a purl-keyed view over the same Package objects so the
        enrichment lands on the map the caller keeps.
        """
        batch_size = self.cli_config.max_purl_batch_size if self.cli_config else 5000
        packages_by_purl = {}
        for package in packages.values():
            qualified_name = package.name
            if package.namespace:
                qualified_name = f"{package.namespace.strip('/')}/{qualified_name}"
            packages_by_purl[f"{package.type}/{qualified_name}@{package.version}"] = package
        self.get_license_text_via_purl(
            packages_by_purl,
            batch_size=batch_size,
        )
        return packages

    def get_full_scan(self, full_scan_id: str) -> FullScan:
        """
        Get a FullScan object for an existing full scan including sbom_artifacts and packages.

        Args:
            full_scan_id: The ID of the full scan to get

        Returns:
            The FullScan object with populated artifacts and packages
        """
        full_scan_metadata = self.sdk.fullscans.metadata(self.config.org_slug, full_scan_id, use_types=True)
        full_scan = FullScan(**asdict(full_scan_metadata.data))
        full_scan_artifacts_dict = self.get_sbom_data(full_scan_id)
        full_scan.sbom_artifacts = self.get_sbom_data_list(full_scan_artifacts_dict)
        full_scan.packages = self.create_packages_dict(full_scan.sbom_artifacts)
        return full_scan

    def create_packages_dict(self, sbom_artifacts: list[SocketArtifact]) -> dict[str, Package]:
        """
        Creates a dictionary of Package objects from SBOM artifacts.

        Args:
            sbom_artifacts: List of SBOM artifacts from the scan

        Returns:
            Dictionary mapping package IDs to Package objects
        """
        packages = {}
        top_level_count = {}
        for artifact in sbom_artifacts:
            package = Package.from_socket_artifact(asdict(artifact))
            if package.id in packages:
                log.debug(f"Duplicate package in SBOM artifacts: {package.id}")
            else:
                package.license_text = self.get_package_license_text(package)
                packages[package.id] = package
                if package.topLevelAncestors:
                    for top_id in package.topLevelAncestors:
                        if top_id not in top_level_count:
                            top_level_count[top_id] = 1
                        else:
                            top_level_count[top_id] += 1

        for package_id, package in packages.items():
            package.transitives = top_level_count.get(package_id, 0)

        return packages

    @staticmethod
    def _create_packages_dict_without_license_text(
        sbom_artifacts: list[SocketArtifact],
    ) -> dict[str, Package]:
        """Like create_packages_dict but skips the license-metadata API call.

        Used when we only need packages for alert extraction (e.g. populating
        GitLab/JSON/SARIF reports from a full scan) and don't need license text.
        """
        packages: dict[str, Package] = {}
        top_level_count: dict[str, int] = {}
        for artifact in sbom_artifacts:
            package = Package.from_socket_artifact(asdict(artifact))
            if package.id not in packages:
                packages[package.id] = package
                if package.topLevelAncestors:
                    for top_id in package.topLevelAncestors:
                        top_level_count[top_id] = top_level_count.get(top_id, 0) + 1

        for package_id, package in packages.items():
            package.transitives = top_level_count.get(package_id, 0)

        return packages

    def get_package_license_text(self, package: Package) -> str:
        """
        Gets the license text for a package if available.

        Args:
            package: Package object to get license text for

        Returns:
            License text if found, empty string otherwise
        """
        if package.license is None:
            return ""

        license_raw = package.license
        data = self.sdk.licensemetadata.post([license_raw], {"includetext": "true"})
        return data[0].get("text") if data and len(data) == 1 else ""

    def get_repo_info(
        self, repo_slug: str, default_branch: str = "socket-default-branch", workspace: str | None = None
    ) -> RepositoryInfo:
        """
        Gets repository information from the Socket API.

        Args:
            repo_slug: Repository slug to get info for
            default_branch: Default branch string to use if the repo doesn't exist
            workspace: Socket workspace the repository belongs to, if any

        Returns:
            RepositoryInfo object

        Raises:
            InfrastructureError: If the token can't read the repository, or the
                repository doesn't exist and can't be created.
        """
        try:
            # Need to switch to either standard logger or not call our module logging so that there isn't a conflict
            # Also need to update the SDK to not emit log in a way that can't be trapped by try/except
            sdk_logger = logging_std.getLogger("socketdev")
            original_level = sdk_logger.level
            sdk_logger.setLevel(logging_std.CRITICAL)
            try:
                response = self.sdk.repos.repo(self.config.org_slug, repo_slug, use_types=True, workspace=workspace)
            finally:
                # This module logs through "socketdev" too, so a failed lookup must not leave it muted.
                sdk_logger.setLevel(original_level)
            if not response.success:
                raise APIFailure(response.message or "Repository lookup failed", status_code=response.status)
        except APIFailure as lookup_error:
            # Only a missing repository should be created. A token without the
            # repo:list scope gets 401/403 here, and treating that as "doesn't
            # exist" would end in a confusing repo:create failure instead.
            if lookup_error.status_code in (401, 403):
                raise InfrastructureError(
                    f"Failed to get repository {repo_slug} (HTTP {lookup_error.status_code}). "
                    "The API token may be missing the repo:list scope."
                ) from lookup_error
            if lookup_error.status_code != 404:
                status = f" (HTTP {lookup_error.status_code})" if lookup_error.status_code else ""
                reason = str(lookup_error).split("\n", 1)[0] or type(lookup_error).__name__
                raise InfrastructureError(f"Failed to get repository {repo_slug}{status}: {reason}") from lookup_error
            log.warning(f"Failed to get repository {repo_slug}, attempting to create it")
            try:
                create_response = self.sdk.repos.post(
                    self.config.org_slug,
                    name=repo_slug,
                    default_branch=default_branch,
                    visibility=self.config.repo_visibility,
                    **({"workspace": workspace} if workspace else {}),
                )

                # Check if the response is empty (failure) or has content (success)
                if not create_response:
                    log.error("Failed to create repository: empty response")
                    raise Exception("Failed to create repository: empty response")
                response = self.sdk.repos.repo(self.config.org_slug, repo_slug, use_types=True, workspace=workspace)
                if not response.success:
                    raise APIFailure(response.message or "Repository lookup failed", status_code=response.status)
                return response.data

            except APIFailure as e:
                status = f" (HTTP {e.status_code})" if e.status_code else ""
                # The SDK appends the request path and response headers after the first line,
                # and some subclasses carry no message at all.
                reason = str(e).split("\n", 1)[0] or type(e).__name__
                message = f"API failure while creating repository {repo_slug}{status}: {reason}"
                if e.status_code == 403 and not isinstance(e, (APIInsufficientQuota, APIOrganizationNotAllowed)):
                    message += "\nA 403 here usually means the API token is missing the repo:create scope."
                raise InfrastructureError(message) from e

        return response.data

    def get_head_scan_for_repo(
        self,
        repo_slug: str,
        workspace: str | None = None,
        scan_type: str | None = None,
    ) -> str | None:
        """
        Gets the head scan ID for a repository.

        Without a workspace or scan type this is the repository's head scan pointer.
        That pointer tracks a single scan for the whole repository rather than one per
        workspace or scan type, so scoped runs instead take the newest matching scan
        on the default branch.

        Args:
            repo_slug: Repository slug to get head scan for
            workspace: Socket workspace the scan belongs to, if any
            scan_type: Socket scan type to match, if any

        Returns:
            Head scan ID if it exists, None otherwise

        Raises:
            APIFailure: If the scoped scan lookup fails. A failed lookup must not
                be reported as "no baseline": the caller answers that by creating an
                empty baseline scan, which reports every dependency in the repository
                as newly added.
        """
        repo_info = self.get_repo_info(repo_slug, workspace=workspace)
        if workspace or scan_type:
            query_params = {
                "repo": repo_slug,
                "branch": repo_info.default_branch,
                "sort": "created_at",
                "direction": "desc",
                "per_page": SCAN_LOOKUP_PAGE_SIZE,
            }
            if workspace:
                query_params["workspace"] = workspace
            if scan_type:
                query_params["scan_type"] = Core.query_param_value(scan_type)
            for results in self._full_scan_result_pages(
                query_params,
                f"Failed to list matching full scans for repo {repo_slug}",
            ):
                scan_id = Core.newest_persisted_scan_id(results)
                if scan_id:
                    return scan_id
            return None
        return repo_info.head_full_scan_id or None

    @staticmethod
    def query_param_value(value):
        """
        Unwraps an enum member so it survives URL encoding.

        The SDK types several query params as str-backed enums (ScanType,
        IntegrationType). urlencode calls str(), which renders a (str, Enum) member
        as "ScanType.SOCKET_TIER1" -- a filter value the API does not recognize.
        """
        return getattr(value, "value", value)

    @staticmethod
    def newest_persisted_scan_id(results: list[dict]) -> str | None:
        """
        Returns the newest scan ID from a full scan listing, skipping temporary scans.

        create_new_diff creates an empty ``tmp`` scan when a repository has no baseline
        yet, and that scan inherits the branch and commit of the run that created it.
        If the real scan then fails, the empty scan is left behind as the newest scan
        for that branch/commit; selecting it as a baseline would report every
        dependency as newly added.

        Args:
            results: Full scan listing results, newest first

        Returns:
            Newest non-temporary scan ID, or None if the listing has none
        """
        for result in results or []:
            if not isinstance(result, dict) or result.get("tmp"):
                continue
            scan_id = result.get("id")
            if scan_id:
                return scan_id
        return None

    def _full_scan_result_pages(
        self,
        query_params: dict,
        failure_message: str,
    ) -> Iterator[list[dict]]:
        """Yields successful full-scan listing pages and rejects failed lookups."""
        request_params = dict(query_params)
        seen_pages = {str(request_params.get("page", 1))}
        per_page = int(request_params.get("per_page", 30))

        while True:
            response = self.sdk.fullscans.get(self.config.org_slug, request_params)
            results = response.get("results") if isinstance(response, dict) else None
            if results is None:
                # The SDK logs and returns {} for any non-200, so a present results
                # key is the only signal that the request itself succeeded.
                raise APIFailure(failure_message)
            yield results

            next_page = response.get("nextPage")
            # The API has historically returned nextPage=1 for a short final page.
            if len(results) < per_page or next_page in (None, 0, "0", False, ""):
                return

            page_key = str(next_page)
            if page_key in seen_pages:
                raise APIFailure(f"{failure_message}: full-scan pagination repeated page {next_page}")
            seen_pages.add(page_key)
            request_params = {**query_params, "page": next_page}

    def first_parent_commits(self, start_commit_sha: str, max_count: int) -> list[str]:
        """
        Lists a commit and its first-parent ancestors, newest first.

        Follows only first parents so a merge commit contributes the branch's own
        history rather than everything merged into it. A shallow checkout simply
        yields fewer commits, which narrows the search rather than failing it.

        Args:
            start_commit_sha: Commit to walk back from, included in the result
            max_count: Maximum number of commits to return

        Returns:
            Commit SHAs, newest first. Empty when the repository or commit is
            unavailable locally.
        """
        target_path = self.cli_config.target_path if self.cli_config else None
        if not target_path:
            return []
        try:
            repo = Repo(target_path)
            output = repo.git.rev_list(
                "--first-parent",
                f"--max-count={max_count}",
                start_commit_sha,
            )
        except Exception as error:
            log.debug(f"Unable to walk history back from {start_commit_sha}: {error}")
            return []
        return [line.strip() for line in output.splitlines() if line.strip()]

    def find_baseline_scan_for_ancestor(
        self,
        repo_slug: str,
        commit_sha: str,
        workspace: str | None = None,
        scan_type: str | None = None,
    ) -> tuple[str | None, str | None, int]:
        """
        Finds the nearest ancestor of a commit that does have a full scan.

        Used when --base-commit-sha names a commit that was never scanned. Squash
        merges and rebases rewrite commits, and a multi-commit push produces one scan
        for the tip, so a merge base can be unscanned even when default-branch
        scanning is configured correctly. Diffing against a slightly older ancestor
        is a wider diff; failing outright is no diff at all.

        Scan listing pages are matched against local first-parent history. All pages
        are considered because scans from other branches and reruns can fill newer
        pages without covering the nearest candidate ancestors.

        Args:
            repo_slug: Repository slug the scan belongs to
            commit_sha: Commit that has no full scan of its own
            workspace: Socket workspace the scan belongs to, if any
            scan_type: Socket scan type to match, if any

        Returns:
            (scan_id, ancestor_commit_sha, commits_back), or (None, None, 0) when no
            scanned ancestor is reachable.
        """
        ancestors = self.first_parent_commits(commit_sha, ANCESTOR_WALK_MAX_DEPTH)
        if not ancestors:
            return None, None, 0

        query_params = {
            "repo": repo_slug,
            "sort": "created_at",
            "direction": "desc",
            "per_page": ANCESTOR_SCAN_LOOKUP_LIMIT,
        }
        if workspace:
            query_params["workspace"] = workspace
        if scan_type:
            query_params["scan_type"] = Core.query_param_value(scan_type)

        scans_by_commit = {}
        ancestor_set = set(ancestors)
        for results in self._full_scan_result_pages(
            query_params,
            f"Failed to list ancestor full scans for repo {repo_slug}",
        ):
            for result in results:
                if not isinstance(result, dict) or result.get("tmp"):
                    continue
                result_commit = result.get("commit_hash")
                scan_id = result.get("id")
                # Newest first, so the first scan seen for a commit is the one to keep.
                if result_commit in ancestor_set and scan_id and result_commit not in scans_by_commit:
                    scans_by_commit[result_commit] = scan_id

        if not scans_by_commit:
            return None, None, 0

        for distance, ancestor in enumerate(ancestors):
            scan_id = scans_by_commit.get(ancestor)
            if scan_id:
                return scan_id, ancestor, distance
        return None, None, 0

    def get_full_scan_id_by_commit(
        self, repo_slug: str, commit_sha: str, workspace: str | None = None, scan_type: str | None = None
    ) -> str | None:
        """
        Finds the most recent full scan for a repository + commit SHA.

        Used by --base-commit-sha to resolve the diff baseline (e.g. the merge-base
        commit of a PR). When the same commit was scanned more than once, the newest
        scan wins.

        Args:
            repo_slug: Repository slug the scan belongs to
            commit_sha: Commit SHA the scan was created from
            workspace: Socket workspace the scan belongs to, if any
            scan_type: Socket scan type to match, if any

        Returns:
            Full scan ID if one exists for that commit, None otherwise
        """
        query_params = {
            "repo": repo_slug,
            "commit_hash": commit_sha,
            "sort": "created_at",
            "direction": "desc",
            "per_page": SCAN_LOOKUP_PAGE_SIZE,
        }
        if workspace:
            query_params["workspace"] = workspace
        if scan_type:
            query_params["scan_type"] = Core.query_param_value(scan_type)

        for results in self._full_scan_result_pages(
            query_params,
            f"Failed to list full scans for commit {commit_sha} in repo {repo_slug}",
        ):
            scan_id = Core.newest_persisted_scan_id(results)
            if scan_id:
                return scan_id
        return None

    def resolve_base_full_scan_id(self, params: FullScanParams) -> str | None:
        """
        Resolves the baseline full scan ID to diff a new scan against.

        Priority: --base-scan-id (used verbatim), then --base-commit-sha (newest
        full scan for that commit, or its nearest scanned first-parent ancestor),
        then the repository's current matching head scan. A --base-commit-sha with
        no reachable scanned ancestor is a hard error rather than a silent fallback
        to the head scan, because diffing against the wrong baseline silently
        misreports which alerts a PR introduces.

        Returns:
            Full scan ID to use as the diff baseline, or None when the repository
            has no head scan yet (caller creates an empty baseline scan).
        """
        if self.cli_config and self.cli_config.base_scan_id:
            log.info(f"Baseline selected: source=explicit-scan scan_id={json.dumps(self.cli_config.base_scan_id)}")
            return self.cli_config.base_scan_id

        if self.cli_config and self.cli_config.base_commit_sha:
            commit_sha = self.cli_config.base_commit_sha
            scan_id = self.get_full_scan_id_by_commit(
                params.repo,
                commit_sha,
                workspace=params.workspace,
                scan_type=params.scan_type,
            )
            baseline_source = "explicit-commit"
            baseline_commit = commit_sha
            if scan_id is None:
                scan_id, ancestor_sha, commits_back = self.find_baseline_scan_for_ancestor(
                    params.repo,
                    commit_sha,
                    workspace=params.workspace,
                    scan_type=params.scan_type,
                )
                if scan_id:
                    baseline_source = "explicit-commit-ancestor"
                    baseline_commit = ancestor_sha
                    log.warning(
                        f"No full scan for commit {commit_sha} (--base-commit-sha). "
                        f"Diffing against its nearest scanned ancestor {ancestor_sha}, "
                        f"{commits_back} commit(s) earlier, so the diff is wider than "
                        "the merge base."
                    )
                else:
                    raise InfrastructureError(
                        f"No full scan found for commit {commit_sha} in repo {params.repo} "
                        "(--base-commit-sha), and no scanned ancestor within "
                        f"{ANCESTOR_WALK_MAX_DEPTH} commits of it. Ensure a scan was "
                        "created for that commit (e.g. the CLI runs on default-branch "
                        "pushes), or pass --base-scan-id instead."
                    )
            log.info(
                f"Baseline selected: source={baseline_source} "
                f"scan_id={json.dumps(scan_id)} commit={json.dumps(baseline_commit)}"
            )
            return scan_id

        try:
            scan_id = self.get_head_scan_for_repo(
                params.repo,
                workspace=params.workspace,
                scan_type=params.scan_type,
            )
        except APIResourceNotFound:
            return None
        except APIFailure as error:
            # Returning None would make the caller create an empty baseline scan,
            # reporting every dependency as newly added, so fail loudly like the
            # --base-commit-sha path above.
            if self.cli_config is None:
                raise
            raise InfrastructureError(
                f"Failed to resolve the matching head scan for repo {params.repo}: {error}"
            ) from error
        if scan_id:
            log.info(f"Baseline selected: source=repository-head scan_id={json.dumps(scan_id)}")
        return scan_id

    @staticmethod
    def update_package_values(pkg: Package) -> Package:
        pkg.type = Package.normalize_type(pkg.type)
        pkg.purl = f"{pkg.name}@{pkg.version}"
        if pkg.namespace:
            pkg.purl = f"{pkg.namespace}/{pkg.purl}"
        pkg.url = Package.socket_url(pkg.type, pkg.namespace, pkg.name, pkg.version)
        return pkg

    def get_license_text_via_purl(self, packages: dict[str, Package], batch_size: int = 5000) -> dict:
        """Get license attribution and details via PURL endpoint in batches.

        Args:
            packages: Dictionary of packages to get license info for
            batch_size: Maximum number of packages to process per API call (1-9999)

        Returns:
            Updated packages dictionary with licenseAttrib and licenseDetails populated
        """
        # Validate batch size
        batch_size = max(1, min(9999, batch_size))

        # Build list of all components
        all_components = []
        for purl in packages:
            full_purl = f"pkg:/{purl}"
            all_components.append({"purl": full_purl})

        # Process in batches
        total_components = len(all_components)
        log.debug(f"Processing {total_components} packages in batches of {batch_size}")

        for i in range(0, total_components, batch_size):
            batch_components = all_components[i : i + batch_size]
            batch_num = (i // batch_size) + 1
            total_batches = (total_components + batch_size - 1) // batch_size
            log.debug(f"Processing batch {batch_num}/{total_batches} ({len(batch_components)} packages)")

            results = self.sdk.purl.post(
                license=True,
                components=batch_components,
                org_slug=self.config.org_slug,
                licenseattrib=True,
                licensedetails=True,
            )

            purl_packages = []
            for result in results:
                ecosystem = result["type"]
                name = result["name"]
                namespace = (result.get("namespace") or "").strip("/")
                if namespace and not name.startswith(f"{namespace}/"):
                    name = f"{namespace}/{name}"
                package_version = result["version"]
                licenseDetails = result.get("licenseDetails")
                licenseAttrib = result.get("licenseAttrib")
                purl = f"{ecosystem}/{name}@{package_version}"
                if purl not in purl_packages and purl in packages:
                    packages[purl].licenseAttrib = licenseAttrib
                    packages[purl].licenseDetails = licenseDetails

        return packages

    def _get_diff_scan_result(  # noqa: C901
        self, head_full_scan_id: str, new_full_scan_id: str, external_href: str | None = None
    ) -> DiffScanResult:
        """Compare two full scans via the diff-scans endpoints, polling for the result.

        Creates a diff-scan resource from the two full scan IDs, then polls
        ``GET /orgs/{org}/diff-scans/{id}?cached=true`` until the API returns the
        computed comparison (200) instead of a processing status (202). Unlike the
        legacy ``fullscans.stream_diff`` call, no request is ever left idle while
        the backend computes, so the comparison survives network idle timeouts.
        See the DIFF_SCAN_POLL_* constants for the polling policy.

        Requires an org token with the ``diff-scans:create``, ``diff-scans:list``
        and ``full-scans:list`` scopes. A returned comparison marked incomplete
        or missing usable package lists raises ``IncompleteComparisonError``.

        Note that cached diff-scan responses always embed per-package license
        details (the API ignores ``omit_license_details`` when ``cached=true``),
        so unlike the legacy streaming comparison there is no lean-response
        option here; see the comment on ``poll_params`` below.

        Args:
            head_full_scan_id: The before/base full scan ID
            new_full_scan_id: The after/head full scan ID
            external_href: Optional pull request or merge request URL to associate
                with the diff scan in the Socket Dashboard

        Returns:
            DiffArtifacts with the added/removed/unchanged/replaced/updated lists
        """
        create_params = {
            "before": head_full_scan_id,
            "after": new_full_scan_id,
            "description": f"Socket Security CLI v{__version__} scan comparison",
        }
        if external_href:
            create_params["external_href"] = external_href
            # external_href is only honored while a diff scan is being created,
            # so a re-run over an already-compared scan pair needs
            # on_duplicate=update to apply the link to the existing resource. It
            # answers 200 with the same {"diff_scan": ...} envelope as a create.
            create_params["on_duplicate"] = "update"
        try:
            result = self.sdk.diffscans.create_from_ids(self.config.org_slug, create_params)
            diff_scan = result.get("diff_scan") or {}
            response_summary = result
        except APIFailure as error:
            if error.status_code != 409:
                raise

            # Reached when there is no pull request context to attach, and on
            # deployments that answer 409 regardless. Do NOT switch this to
            # on_duplicate=redirect: the SDK follows that 302 automatically with
            # a GET that lacks cached=true, which can leave the connection idle
            # while an existing diff scan is still computing. Resolve the
            # duplicate explicitly so every result fetch continues through the
            # bounded cached polling path below.
            existing = self.sdk.diffscans.list(
                self.config.org_slug,
                params={
                    "before_full_scan_id": head_full_scan_id,
                    "after_full_scan_id": new_full_scan_id,
                    "per_page": 1,
                },
            )
            matches = existing.get("results") or []
            diff_scan = matches[0] if matches else {}
            response_summary = existing

        diff_scan_id = diff_scan.get("id")
        if not diff_scan_id:
            raise Exception(
                f"Error creating or resolving diff scan: unexpected response: {str(response_summary)[:500]}"
            )
        # Logged at INFO, not debug: this is the only identifier that ties a slow or
        # failed comparison in a CI log back to a server-side diff scan, and it is
        # needed even when the run later falls back to the streaming comparison.
        log.info(f"Diff scan created: id={diff_scan_id}")

        # The create and list endpoints are metadata-only. Always fetch artifacts
        # through GET below, even if an unexpected/legacy response happens to embed
        # them, so omit_unchanged and the bounded cached-polling contract cannot be
        # bypassed by an eager response.
        artifacts_dict = None
        completed_diff_url = None
        completed_old_scan_url = None
        completed_new_scan_url = None

        # cached=true is the polling contract (202 while computing, 200 when
        # ready). The API ignores omit_license_details when cached=true - cached
        # results always embed license details - so there is no lean-response
        # option on this path (unlike stream_diff with
        # include_license_details=false, the lean-payload mitigation). If that extra
        # payload ever gets a response truncated on a huge dependency tree,
        # response.json() fails and the caller falls back to the legacy
        # streaming comparison, which still requests the lean payload.
        #
        # Verified against the live API: passing omit_license_details alongside
        # cached=true leaves the license fields in the response, but omit_unchanged
        # IS honored and drops the unchanged artifacts entirely (~1.1 KB each), so
        # it is requested whenever no enabled output reads them. See
        # _requires_unchanged_artifacts.
        poll_params = {"cached": "true"}
        omit_unchanged = not self._requires_unchanged_artifacts()
        if omit_unchanged:
            poll_params["omit_unchanged"] = "true"
        poll_start = time.monotonic()
        deadline = poll_start + DIFF_SCAN_POLL_TIMEOUT_SECONDS
        interval = DIFF_SCAN_POLL_INITIAL_INTERVAL_SECONDS
        # Tracked so the completion log can separate backend compute time from time the
        # result spent ready-but-unpolled: the wait before the final poll bounds the
        # latter, which is otherwise invisible in a CI log.
        polls = 0
        last_interval = 0.0
        while artifacts_dict is None:
            try:
                response = self.sdk.diffscans.get(self.config.org_slug, diff_scan_id, params=poll_params)
            except APIFailure as error:
                if not error.is_transient_error():
                    raise
                # A dropped/timed-out poll is retryable: the diff scan keeps
                # computing server-side regardless of what happens to any one poll.
                log.warning(
                    f"Transient error polling diff scan {diff_scan_id} "
                    f"({type(error).__name__}), retrying in {interval:.0f}s"
                )
                response = {"status": "processing"}
            polls += 1
            if response.get("status") != "processing":
                scan = response.get("diff_scan")
                if response.get("incomplete") or (isinstance(scan, dict) and scan.get("incomplete")):
                    raise IncompleteComparisonError(
                        f"The scan comparison is incomplete (diff scan {diff_scan_id}): the API "
                        "could not compare every package, so alerts may be missing. Failing "
                        "instead of reporting a result that may not cover the whole change."
                    )
                if not isinstance(scan, dict):
                    # The SDK returns {} for HTTP 204. The caller can use streaming.
                    raise RuntimeError(f"Error fetching diff scan {diff_scan_id}: response has no diff_scan object")
                artifacts_dict = scan.get("artifacts")
                if not isinstance(artifacts_dict, dict):
                    raise IncompleteComparisonError(
                        f"The scan comparison is incomplete (diff scan {diff_scan_id}). "
                        "The response is missing a valid artifacts object."
                    )
                for key in ("added", "removed", "unchanged", "replaced", "updated"):
                    # The API uses null for unchanged artifacts when omit_unchanged is set.
                    allowed_types = (list, type(None)) if key == "unchanged" and omit_unchanged else (list,)
                    if key not in artifacts_dict or not isinstance(artifacts_dict[key], allowed_types):
                        raise IncompleteComparisonError(
                            f"The scan comparison is incomplete (diff scan {diff_scan_id}). "
                            f"The response is missing a valid artifacts.{key} list."
                        )
                completed_diff_url = normalize_report_url(scan.get("html_url"))
                completed_old_scan_url = matching_full_scan_url(scan.get("before_full_scan"), head_full_scan_id)
                completed_new_scan_url = matching_full_scan_url(scan.get("after_full_scan"), new_full_scan_id)
                log.info(
                    "Diff scan comparison ready in "
                    f"{time.monotonic() - poll_start:.2f}s: id={diff_scan_id}, "
                    f"polls={polls}, wait_before_final_poll={last_interval:.0f}s, "
                    f"omit_unchanged={str(omit_unchanged).lower()}"
                )
                break
            if time.monotonic() >= deadline:
                raise Exception(
                    f"Timed out waiting for diff scan {diff_scan_id} after {DIFF_SCAN_POLL_TIMEOUT_SECONDS:.0f} seconds"
                )
            log.debug(f"Diff scan {diff_scan_id} still processing, polling again in {interval:.0f}s")
            time.sleep(interval)
            last_interval = interval
            interval = min(interval * DIFF_SCAN_POLL_BACKOFF_MULTIPLIER, DIFF_SCAN_POLL_MAX_INTERVAL_SECONDS)

        return create_diff_scan_result(
            artifacts_dict,
            diff_scan_id,
            diff_url=completed_diff_url,
            old_scan_url=completed_old_scan_url,
            new_scan_url=completed_new_scan_url,
        )

    def get_diff_scan_artifacts(
        self, head_full_scan_id: str, new_full_scan_id: str, external_href: str | None = None
    ) -> DiffArtifacts:
        return self._get_diff_scan_result(
            head_full_scan_id,
            new_full_scan_id,
            external_href=external_href,
        ).artifacts

    def _requires_unchanged_artifacts(self) -> bool:
        """Whether any enabled output reads the unchanged half of a comparison.

        A cached diff-scan response embeds every unchanged artifact at roughly 1 KB
        each, so on a large dependency tree they are almost the entire payload
        (~11 MB for a tree of ~10k unchanged packages) even though most runs never
        look at them. Every consumer is behind an opt-in flag:

        - ``--strict-blocking`` reads ``diff.unchanged_alerts`` to block on
          pre-existing issues (socketcli, output, alert_selection, slack plugin).
        - ``--enable-gitlab-security`` includes them in the GitLab dependency
          scanning report (Messages.create_security_comment_gitlab).
        - ``--generate-license`` enumerates ``diff.packages``, which must list every
          dependency, not just the changed ones.
        - ``--legal-format fossa`` reports all currently-present issues, matching
          FOSSA's point-in-time snapshot semantics.

        ``Diff.to_dict`` also serializes them but has no callers. When cli_config is
        absent the caller is unknown, so the full payload is kept.

        Keep this in sync with those consumers; test_unchanged_artifacts_gating
        pins the list.
        """
        config = self.cli_config
        if config is None:
            return True
        return bool(
            getattr(config, "strict_blocking", False)
            or getattr(config, "enable_gitlab_security", False)
            or getattr(config, "generate_license", False)
            or getattr(config, "legal_format", "socket") == "fossa"
        )

    def _get_package_comparison(  # noqa: C901
        self,
        head_full_scan_id: str,
        new_full_scan_id: str,
        include_license_details: bool = False,
        external_href: str | None = None,
    ) -> PackageComparisonResult:
        """
        Get packages that were added and removed between scans.

        Args:
            head_full_scan_id: Previous scan (maybe None if first scan)
            new_full_scan_id: New scan just created
            include_license_details: Whether to ask the *legacy streaming* diff
                endpoint to embed per-package license attribution/details in the
                response. Only consulted on the fallback path: the primary
                diff-scans path always receives embedded license details, since
                the API ignores ``omit_license_details`` for cached reads (see
                get_diff_scan_artifacts).

                Defaults to ``False`` on purpose. The diff endpoint exists to
                compare alerts between two scans; the license fields it can embed
                are never consumed off the diff:
                  * When ``--generate-license`` is OFF, the only consumer of
                    ``Package.licenseDetails``/``licenseAttrib`` (the legal/FOSSA
                    artifact builder) is never invoked, so the embedded license
                    data is parsed and then dropped on the floor.
                  * When ``--generate-license`` is ON, ``get_license_text_via_purl``
                    re-fetches license data from the dedicated PURL endpoint and
                    OVERWRITES whatever the diff embedded, before anything reads it.
                Either way the embedded license payload is dead weight, and on
                large dependency trees it inflated the diff response past ~2.3MB
                and truncated it mid-string, crashing ``response.json()``.
                Defaulting to ``False`` keeps the
                diff lean with zero change to any output artifact. The parameter
                is retained as an explicit override seam, not wired to the
                ``--exclude-license-details`` user flag (which still governs the
                human-facing dashboard report URL).
            external_href: Optional pull request or merge request URL to associate
                with the primary diff-scan resource

        Returns:
            Added, removed, and all-package maps plus the completed diff ID
        """

        log.info(f"Comparing scans - Head scan ID: {head_full_scan_id}, New scan ID: {new_full_scan_id}")
        diff_start = time.time()
        comparison = None
        try:
            comparison = self._get_diff_scan_result(
                head_full_scan_id,
                new_full_scan_id,
                external_href=external_href,
            )
        except IncompleteComparisonError:
            # Streaming reads the same scans and cannot report completeness.
            raise
        except Exception as error:
            # SDK error messages can span many lines (path + response headers); the
            # first line carries the status, which is all the warning needs.
            error_summary = str(error).strip().splitlines()[0] if str(error).strip() else ""
            log.warning(
                f"Diff scan comparison failed with {type(error).__name__}({error_summary}), "
                "falling back to the streaming scan comparison"
            )
            log.info(f"Diff comparison mode: requested=diff-scan effective=streaming reason={type(error).__name__}")

        if comparison is None:
            try:
                stream_response = self.sdk.fullscans.stream_diff(
                    self.config.org_slug,
                    head_full_scan_id,
                    new_full_scan_id,
                    use_types=True,
                    include_license_details=str(include_license_details).lower(),
                )
                diff_artifacts = stream_response.data.artifacts
                comparison = DiffScanResult(
                    artifacts=diff_artifacts,
                    diff_scan_id=None,
                    diff_url=normalize_report_url(getattr(stream_response.data, "diff_report_url", None)),
                )
            except APIFailure as e:
                log.error(f"API Error: {e}")
                # API failures are mapped to the configured infrastructure exit code by cli().
                raise
            except Exception as e:
                import traceback

                log.error(f"Error getting diff report: {e!s}")
                log.error(f"Stack trace:\n{traceback.format_exc()}")
                raise

        diff_end = time.time()
        log.info(f"Diff Report Gathered in {diff_end - diff_start:.2f} seconds")

        # Left in, the invalid-socket-facts marker reads as a newly added blocking package.
        # Drop it from every bucket before the counts below, which should describe what the
        # CLI actually reports on.
        marker_found = False
        buckets: dict[str, list] = {}
        for name in ("added", "removed", "unchanged", "replaced", "updated"):
            bucket = getattr(comparison.artifacts, name)
            buckets[name] = [a for a in bucket if not Core.is_invalid_facts_marker(a)]
            marker_found = marker_found or len(buckets[name]) != len(bucket)
        Core.warn_if_invalid_facts_marker(marker_found)

        log.info("Diff report artifact counts:")
        for name, bucket in buckets.items():
            log.info(f"{name.capitalize()}: {len(bucket)}")

        added_artifacts = buckets["added"] + buckets["updated"]
        removed_artifacts = buckets["removed"] + buckets["replaced"]
        unchanged_artifacts = buckets["unchanged"]

        added_packages: dict[str, Package] = {}
        removed_packages: dict[str, Package] = {}
        packages: dict[str, Package] = {}
        for artifact in added_artifacts:
            try:
                pkg = Package.from_diff_artifact(asdict(artifact))
                pkg = Core.update_package_values(pkg)
                added_packages[artifact.id] = pkg
                full_purl = f"{pkg.type}/{pkg.purl}"
                if full_purl not in packages:
                    packages[full_purl] = pkg
            except KeyError:
                log.error(f"KeyError: Could not create package from added artifact {artifact.id}")
                log.error(f"Artifact details - name: {artifact.name}, version: {artifact.version}")
                log.error("No matching packages found in new_full_scan")

        for artifact in unchanged_artifacts:
            try:
                pkg = Package.from_diff_artifact(asdict(artifact))
                pkg = Core.update_package_values(pkg)
                full_purl = f"{pkg.type}/{pkg.purl}"
                if full_purl not in packages:
                    packages[full_purl] = pkg
            except KeyError:
                log.error(f"KeyError: Could not create package from unchanged artifact {artifact.id}")
                log.error(f"Artifact details - name: {artifact.name}, version: {artifact.version}")
                log.error("No matching packages found in new_full_scan")

        for artifact in removed_artifacts:
            try:
                pkg = Package.from_diff_artifact(asdict(artifact))
                pkg = Core.update_package_values(pkg)
                removed_packages[artifact.id] = pkg
            except KeyError:
                log.error(f"KeyError: Could not create package from removed artifact {artifact.id}")
                log.error(f"Artifact details - name: {artifact.name}, version: {artifact.version}")
                log.error("No matching packages found in head_full_scan")

        # Only fetch license details if generate_license is enabled
        if self.cli_config and self.cli_config.generate_license:
            log.debug("Fetching license details via PURL endpoint")
            batch_size = self.cli_config.max_purl_batch_size if self.cli_config else 5000
            packages = self.get_license_text_via_purl(packages, batch_size=batch_size)
        else:
            log.debug("Skipping PURL endpoint call (--generate-license not set)")

        return PackageComparisonResult(
            added_packages=added_packages,
            removed_packages=removed_packages,
            packages=packages,
            diff_scan_id=comparison.diff_scan_id,
            diff_url=comparison.diff_url,
            old_scan_url=comparison.old_scan_url,
            new_scan_url=comparison.new_scan_url,
        )

    def get_added_and_removed_packages(
        self,
        head_full_scan_id: str,
        new_full_scan_id: str,
        include_license_details: bool = False,
        external_href: str | None = None,
    ) -> tuple[dict[str, Package], dict[str, Package], dict[str, Package]]:
        result = self._get_package_comparison(
            head_full_scan_id,
            new_full_scan_id,
            include_license_details=include_license_details,
            external_href=external_href,
        )
        return result.added_packages, result.removed_packages, result.packages

    def create_new_diff(  # noqa: C901
        self,
        paths: list[str],
        params: FullScanParams,
        no_change: bool = False,
        save_files_list_path: str | None = None,
        save_manifest_tar_path: str | None = None,
        base_paths: list[str] | None = None,
        explicit_files: list[str] | None = None,
        external_href: str | None = None,
    ) -> Diff:
        """Create a new diff using the Socket SDK.

        Args:
            paths: List of paths to look for manifest files
            params: Query params for the Full Scan endpoint
            no_change: If True, return empty diff
            save_files_list_path: Optional path to save submitted files list for debugging
            save_manifest_tar_path: Optional path to save manifest files tar.gz archive
            base_paths: List of base paths for the scan (optional)
            explicit_files: Optional list of explicit files to use instead of discovering files
            external_href: Optional pull request or merge request URL to associate
                with the diff scan
        """
        log.debug(f"starting create_new_diff with no_change: {no_change}")
        if no_change:
            return Diff(id="NO_DIFF_RAN", diff_url="", report_url="")

        # Use explicit files if provided, otherwise find manifest files from all paths
        if explicit_files is not None:
            all_files = explicit_files
            log.debug(f"Using {len(all_files)} explicit files instead of discovering files")
        else:
            all_files = []
            for path in paths:
                files = self.find_files(path)
                all_files.extend(files)

        self._log_scan_configuration(
            paths,
            params,
            all_files,
            manifest_source="provided" if explicit_files is not None else "discovered",
            base_paths=base_paths,
        )

        # Save submitted files list if requested
        if save_files_list_path and all_files:
            self.save_submitted_files_list(all_files, save_files_list_path)

        # Save manifest tar.gz if requested (use first path as base)
        if save_manifest_tar_path and all_files and paths:
            self.save_manifest_tar(all_files, save_manifest_tar_path, paths[0])

        # If no supported files found, create empty scan for comparison
        scan_files = all_files
        if not all_files:
            log.info("No supported manifest files found - creating empty scan for diff comparison")
            scan_files = Core.empty_head_scan_file()

        # Resolve the baseline scan: --base-scan-id / --base-commit-sha override
        # the repository's head scan (None only when the repo has no head scan yet).
        head_full_scan_id = self.resolve_base_full_scan_id(params)
        has_baseline = head_full_scan_id is not None

        # If no head scan exists, create an empty baseline scan
        baseline_report_url = None
        if head_full_scan_id is None:
            log.info("No previous scan found - creating empty baseline scan")
            new_params = copy.deepcopy(params.__dict__)
            new_params.pop("include_license_details")
            tmp_params = FullScanParams(**new_params)
            tmp_params.include_license_details = params.include_license_details
            tmp_params.tmp = True
            tmp_params.set_as_pending_head = False
            tmp_params.make_default_branch = False

            # Create baseline scan with empty file
            empty_files = Core.empty_head_scan_file()
            try:
                head_full_scan = self.create_full_scan(empty_files, tmp_params, base_paths=base_paths)
                head_full_scan_id = head_full_scan.id
                baseline_report_url = normalize_report_url(getattr(head_full_scan, "html_report_url", None))
                log.info(f"Baseline selected: source=empty scan_id={json.dumps(head_full_scan_id)}")

                # Clean up the temporary empty file
                for temp_file in empty_files:
                    try:
                        os.unlink(temp_file)
                        log.debug(f"Cleaned up temporary file: {temp_file}")
                    except OSError as e:
                        log.warning(f"Failed to clean up temporary file {temp_file}: {e}")
            except Exception:
                # Clean up temp files even if scan creation fails
                for temp_file in empty_files:
                    with contextlib.suppress(OSError):
                        os.unlink(temp_file)
                raise

        # Create new scan
        temp_files_to_cleanup = []
        if not all_files:  # We're using empty scan files
            temp_files_to_cleanup = scan_files

        try:
            new_scan_start = time.time()
            new_full_scan = self.create_full_scan(scan_files, params, base_paths=base_paths)
            new_scan_end = time.time()
            log.info(f"Total time to create new full scan: {new_scan_end - new_scan_start:.2f}")
        except APIFailure as e:
            log.error(f"API Error: {e}")
            # Clean up temp files if any
            for temp_file in temp_files_to_cleanup:
                with contextlib.suppress(OSError):
                    os.unlink(temp_file)
            # API failures are mapped to the configured infrastructure exit code by cli().
            raise
        except Exception as e:
            import traceback

            log.error(f"Error creating new full scan: {e!s}")
            log.error(f"Stack trace:\n{traceback.format_exc()}")
            # Clean up temp files if any
            for temp_file in temp_files_to_cleanup:
                with contextlib.suppress(OSError):
                    os.unlink(temp_file)
            raise
        finally:
            # Clean up temporary empty files if they were created
            for temp_file in temp_files_to_cleanup:
                try:
                    os.unlink(temp_file)
                    log.debug(f"Cleaned up temporary file: {temp_file}")
                except OSError as e:
                    log.warning(f"Failed to clean up temporary file {temp_file}: {e}")

        # Handle diff generation - now we always have both scans.
        #
        # Note: we intentionally do NOT forward params.include_license_details
        # (the --exclude-license-details user flag) into the diff request. The
        # diff path never consumes embedded license data (see
        # get_added_and_removed_packages docstring), so requesting it only bloats
        # the response and risks the truncation crash on large repos. The
        # user flag still controls the dashboard report URL below; it just no
        # longer gates this internal diff payload.
        comparison = self._get_package_comparison(
            head_full_scan_id,
            new_full_scan.id,
            include_license_details=False,
            external_href=external_href,
        )
        added_packages = comparison.added_packages
        removed_packages = comparison.removed_packages
        packages = comparison.packages

        unchanged_packages = Core.get_unchanged_packages(packages, added_packages, removed_packages)
        existing_changed_packages = {}
        if has_baseline and getattr(self.cli_config, "strict_blocking", False):
            baseline_names = {
                Core._package_identity(package.type, package.namespace, package.name, "")[:3]
                for bucket in (removed_packages, unchanged_packages)
                for package in bucket.values()
            }
            existing_changed_packages = {
                package_id: copy.copy(package)
                for package_id, package in added_packages.items()
                if package.diffType == "updated"
                or Core._package_identity(package.type, package.namespace, package.name, "")[:3] in baseline_names
            }
        if self._requires_unchanged_alerts():
            self.add_existing_alerts_from_full_scan(
                unchanged_packages,
                new_full_scan.id,
                changed_packages=existing_changed_packages,
            )

        diff = self.create_diff_report(
            added_packages,
            removed_packages,
            unchanged_packages,
            existing_changed_packages=existing_changed_packages,
        )
        diff.packages = packages

        diff.set_scan_ids(
            new_full_scan.id,
            old_scan_id=head_full_scan_id,
            diff_scan_id=comparison.diff_scan_id,
        )

        old_scan_url = comparison.old_scan_url or baseline_report_url
        new_scan_url = comparison.new_scan_url or normalize_report_url(getattr(new_full_scan, "html_report_url", None))
        diff.old_scan_url = old_scan_url
        diff.new_scan_url = new_scan_url
        diff.report_url = (
            new_scan_url
            if params.include_license_details
            else add_query_params(new_scan_url, {"include_license_details": "false"})
        )
        diff.diff_url = comparison.diff_url

        # PR/MR runs previously logged only the scan IDs, so a CI log had no link to the
        # result. Logged here rather than at each call site so every diff flow gets it.
        if diff.diff_url:
            log.info(f"Diff report URL: {diff.diff_url}")

        return diff

    def _requires_unchanged_alerts(self) -> bool:
        """Whether an enabled output reads alerts on unchanged packages.

        ``--strict-blocking`` fails the run on them, and the GitLab security report
        and FOSSA-format output list every current finding, not only new ones.
        A subset of _requires_unchanged_artifacts.
        """
        config = self.cli_config
        if config is None:
            return False
        return bool(
            getattr(config, "strict_blocking", False)
            or getattr(config, "enable_gitlab_security", False)
            or getattr(config, "legal_format", "socket") == "fossa"
        )

    def add_existing_alerts_from_full_scan(
        self,
        unchanged_packages: dict[str, Package],
        full_scan_id: str,
        *,
        changed_packages: dict[str, Package] | None = None,
    ) -> None:
        """Load alerts for unchanged and optionally changed packages from the new full scan.

        The cached comparison keeps only new alerts, so it omits alerts that
        persist across a version change as well as alerts on unchanged packages.
        The full scan carries current alerts with their policy actions. Match
        packages by artifact ID, then by ecosystem, namespace, name and version.

        The streaming fallback can supply unchanged alerts itself. Changed
        packages, when requested, always need the full scan. A failed fetch or
        unmatched package raises so strict blocking can evaluate all existing alerts.
        """
        packages_to_load = dict(changed_packages or {})
        if any(package.alerts for package in unchanged_packages.values()):
            log.debug("The comparison already includes alerts on unchanged packages")
        else:
            packages_to_load.update(unchanged_packages)
        if not packages_to_load:
            return

        package_kind = "current" if changed_packages else "unchanged"
        start = time.time()
        by_id: dict[str, list[dict]] = {}
        by_identity: dict[tuple[str, str, str, str], list[dict]] = {}
        for artifact in self.get_sbom_data(full_scan_id).values():
            data = asdict(artifact)
            alerts = data.get("alerts") or []
            by_id[data["id"]] = alerts
            by_identity[Core._package_identity(data["type"], data.get("namespace"), data["name"], data["version"])] = (
                alerts
            )

        matched = 0
        alert_count = 0
        for package in packages_to_load.values():
            alerts = by_id.get(package.id)
            if alerts is None:
                alerts = by_identity.get(
                    Core._package_identity(package.type, package.namespace, package.name, package.version)
                )
            if alerts is None:
                continue
            package.alerts = alerts
            matched += 1
            alert_count += len(alerts)

        log.info(
            f"Loaded {alert_count} alerts for {matched} of {len(packages_to_load)} "
            f"{package_kind} packages from full scan {full_scan_id} in {time.time() - start:.2f}s"
        )
        if matched < len(packages_to_load):
            raise InfrastructureError(
                f"{len(packages_to_load) - matched} of {len(packages_to_load)} {package_kind} packages "
                f"were not found in full scan {full_scan_id}; unable to evaluate all existing alerts."
            )

    @staticmethod
    def _package_identity(package_type, namespace, name, version) -> tuple[str, str, str, str]:
        return (
            str(Package.normalize_type(package_type) or ""),
            (namespace or "").strip("/"),
            name or "",
            version or "",
        )

    @staticmethod
    def get_unchanged_packages(
        packages: dict[str, Package],
        added_packages: dict[str, Package],
        removed_packages: dict[str, Package],
    ) -> dict[str, Package]:
        """Return the packages in ``packages`` that were neither added nor removed.

        ``packages`` is keyed by ``type/purl`` while the added and removed dicts are
        keyed by artifact ID, so membership is checked on ``Package.id``. The result
        is keyed by artifact ID to match the other two, which is what
        ``get_source_data`` expects when it resolves ``topLevelAncestors``.
        """
        return {
            pkg.id: pkg for pkg in packages.values() if pkg.id not in added_packages and pkg.id not in removed_packages
        }

    def create_diff_report(
        self,
        added_packages: dict[str, Package],
        removed_packages: dict[str, Package],
        unchanged_packages: dict[str, Package] | None = None,
        direct_only: bool = True,
        *,
        existing_changed_packages: dict[str, Package] | None = None,
    ) -> Diff:
        """
        Creates a diff report comparing two sets of packages.

        Takes packages that were added and removed between two scans and:
        1. Records new/removed packages (direct only by default)
        2. Collects alerts from both sets of packages
        3. Determines new capabilities introduced
        4. Optionally collects existing alerts for --strict-blocking

        Args:
            added_packages: Dict of packages added in new scan
            removed_packages: Dict of packages removed in new scan
            unchanged_packages: Dict of packages that didn't change (for --strict-blocking)
            direct_only: If True, only direct dependencies are included in new/removed lists
                        (but alerts are still processed for all packages)
            existing_changed_packages: Added/updated packages with alerts from the new full scan

        Returns:
            Diff object containing the comparison results
        """
        diff = Diff()

        alerts_in_added_packages: dict[str, list[Issue]] = {}
        alerts_in_removed_packages: dict[str, list[Issue]] = {}
        alerts_in_unchanged_packages: dict[str, list[Issue]] = {}
        current_packages = {**(unchanged_packages or {}), **added_packages}

        seen_packages: dict[str, set[tuple[str, str, str, str]]] = {
            "added": set(),
            "updated": set(),
            "removed": set(),
            "replaced": set(),
        }

        for package_id, package in added_packages.items():
            purl = self.create_purl(package_id, added_packages)
            package_identity = self._package_identity(purl.ecosystem, package.namespace, purl.name, purl.version)

            change_type = "updated" if package.diffType == "updated" else "added"
            target = diff.updated_packages if change_type == "updated" else diff.new_packages
            if (not direct_only or package.direct) and package_identity not in seen_packages[change_type]:
                target.append(purl)
                seen_packages[change_type].add(package_identity)

            self.add_package_alerts_to_collection(
                package=package, alerts_collection=alerts_in_added_packages, packages=added_packages
            )

        for package_id, package in removed_packages.items():
            purl = self.create_purl(package_id, removed_packages)
            package_identity = self._package_identity(purl.ecosystem, package.namespace, purl.name, purl.version)

            change_type = "replaced" if package.diffType == "replaced" else "removed"
            target = diff.replaced_packages if change_type == "replaced" else diff.removed_packages
            if (not direct_only or package.direct) and package_identity not in seen_packages[change_type]:
                target.append(purl)
                seen_packages[change_type].add(package_identity)

            self.add_package_alerts_to_collection(
                package=package, alerts_collection=alerts_in_removed_packages, packages=removed_packages
            )

        # Process unchanged packages for --strict-blocking support
        if unchanged_packages:
            for package_id, package in unchanged_packages.items():
                # Skip packages that are in added or removed (they're already processed)
                if package_id in added_packages or package_id in removed_packages:
                    continue

                self.add_package_alerts_to_collection(
                    package=package, alerts_collection=alerts_in_unchanged_packages, packages=unchanged_packages
                )

        diff.new_alerts = Core.get_new_alerts(alerts_in_added_packages, alerts_in_removed_packages)

        diff.unchanged_alerts = Core.get_unchanged_alerts(alerts_in_unchanged_packages)
        if existing_changed_packages:
            current_changed_alerts: dict[str, list[Issue]] = {}
            for package in existing_changed_packages.values():
                self.add_package_alerts_to_collection(
                    package=package,
                    alerts_collection=current_changed_alerts,
                    packages=current_packages,
                )
            current_findings = Core._consolidate_reportable_alerts(
                alert
                for group in (diff.new_alerts, diff.unchanged_alerts, *current_changed_alerts.values())
                for alert in group
            )
            # Keep the comparison's classification when a finding also appears in the full scan.
            diff.new_alerts = [current_findings.pop(alert.consolidation_key()) for alert in diff.new_alerts]
            diff.unchanged_alerts = list(current_findings.values())

        # Get removed alerts (for completeness)
        diff.removed_alerts = Core.get_removed_alerts(alerts_in_removed_packages)

        diff.new_capabilities = Core.get_capabilities_for_added_packages(added_packages)

        Core.add_purl_capabilities(diff)
        if not hasattr(diff, "diff_url"):
            diff.diff_url = None
        if not hasattr(diff, "report_url"):
            diff.report_url = None

        return diff

    def create_purl(self, package_id: str, packages: dict[str, Package]) -> Purl:
        """
        Creates the extended PURL data for package identification and tracking.

        Args:
            package_id: Package ID to create PURL data for
            packages: Dictionary of all packages for transitive dependency lookup

        Returns:
            Purl object containing package metadata and dependency information
        """
        package = packages[package_id]
        introduced_by = Core.get_source_data(package, packages)
        return Purl(
            id=package.id,
            name=package.name,
            version=package.version,
            ecosystem=package.type,
            direct=package.direct,
            introduced_by=introduced_by,
            author=package.author or [],
            size=package.size,
            transitives=package.transitives,
            url=package.url,
            purl=package.purl,
            scores=package.score,
        )

    @staticmethod
    def get_source_data(package: Package, packages: dict) -> list:
        """
        Determines how a package was introduced into the dependency tree.

        For direct dependencies, records the manifest file.
        For transitive dependencies, records the top-level package that introduced it.

        Args:
            package: Package to analyze
            packages: Dictionary of all packages for ancestor lookup

        Returns:
            List of tuples containing (source, manifest_file) information
        """
        introduced_by = []
        if package.direct:
            manifests = ""
            if not hasattr(package, "manifestFiles") or package.manifestFiles is None:
                return introduced_by
            for manifest_data in package.manifestFiles:
                manifest_file = manifest_data.get("file")
                manifests += f"{manifest_file};"
            manifests = manifests.rstrip(";")
            source = ("direct", manifests)
            introduced_by.append(source)
        else:
            if not package.topLevelAncestors:
                return introduced_by
            for top_id in package.topLevelAncestors:
                top_package = packages.get(top_id)
                if top_package:
                    manifests = ""
                    ancestor_name = (
                        f"{top_package.namespace}/{top_package.name}" if top_package.namespace else top_package.name
                    )
                    top_purl = f"{top_package.type}/{ancestor_name}@{top_package.version}"
                    if hasattr(top_package, "manifestFiles") and top_package.manifestFiles:
                        for manifest_data in top_package.manifestFiles:
                            manifest_file = manifest_data.get("file")
                            manifests += f"{manifest_file};"
                        manifests = manifests.rstrip(";")
                        source = (top_purl, manifests)
                        introduced_by.append(source)
                else:
                    pass
                    # log.debug(f"Unable to get top level package info for {top_id}")
        return introduced_by

    @staticmethod
    def add_purl_capabilities(diff: Diff) -> None:
        """
        Adds capability information to the diff's added and updated packages.

        Both lists are walked because an updated package is still newly present at
        its new version, so its capabilities are as relevant as an added one's.

        Args:
            diff: Diff object to update with capability information
        """
        for attribute in ("new_packages", "updated_packages"):
            packages = []
            for purl in getattr(diff, attribute):
                updated = purl
                if purl.id in diff.new_capabilities:
                    updated = Purl(**{**purl.__dict__, "capabilities": diff.new_capabilities[purl.id]})
                packages.append(updated)
            setattr(diff, attribute, packages)

    def add_package_alerts_to_collection(self, package: Package, alerts_collection: dict, packages: dict) -> dict:
        """
        Processes alerts from a package and adds them to a shared alerts collection.

        Args:
            package: Package to process alerts from
            alerts_collection: Dictionary to store processed alerts
            packages: Dictionary of all packages for dependency lookup

        Returns:
            Updated alerts collection dictionary
        """
        default_props = type(
            "EmptyProps", (), {"description": "", "title": "", "suggestion": "", "nextStepTitle": ""}
        )()

        for alert_item in package.alerts:
            alert = Alert(**alert_item)
            props = getattr(self.config.all_issues, alert.type, default_props)
            introduced_by = self.get_source_data(package, packages)

            # Title resolution order:
            #   1. SDK-provided title (props.title) if non-empty
            #   2. Explicit override for known-but-unmapped alert types (e.g. gptDidYouMean)
            #   3. Hard-coded special cases (e.g. licenseSpdxDisj)
            #   4. Humanized alert.type as last-resort fallback
            title = props.title
            if not title:
                title = _ALERT_TYPE_TITLE_OVERRIDES.get(alert.type, "")
            if not title and alert.type == "licenseSpdxDisj":
                title = "License Policy Violation"
            if not title:
                title = _humanize_alert_type(alert.type)

            action = alert_item.get("action")
            issue_alert = Issue(
                pkg_type=package.type,
                pkg_name=package.name,
                pkg_version=package.version,
                api_action=action if isinstance(action, str) else None,
                pkg_id=package.id,
                props=alert.props,
                key=alert.key,
                type=alert.type,
                severity=alert.severity,
                description=props.description,
                title=title,
                suggestion=props.suggestion,
                next_step_title=props.nextStepTitle,
                introduced_by=introduced_by,
                manifest_files=package.manifestFiles or [],
                direct=bool(package.direct),
                purl=package.purl,
                url=package.url,
            )

            # Use action from API (from security policy, label policy, triage, etc.)
            if issue_alert.api_action in ("error", "warn", "monitor", "ignore"):
                setattr(issue_alert, issue_alert.api_action, True)
            action_after_ignore = alert_item.get("actionAfterPullRequestIgnore")
            if isinstance(action_after_ignore, str) and action_after_ignore:
                issue_alert.action_after_pull_request_ignore = action_after_ignore

            if issue_alert.key not in alerts_collection:
                alerts_collection[issue_alert.key] = [issue_alert]
            else:
                alerts_collection[issue_alert.key].append(issue_alert)

        return alerts_collection

    @staticmethod
    def save_file(file_name: str, content: str) -> None:
        """
        Saves content to a file, raising an error if the save fails.

        Args:
            file_name: Path to save the file
            content: Content to write to the file

        Raises:
            IOError: If file cannot be written
        """
        try:
            with open(file_name, "w") as f:
                f.write(content)
        except OSError as e:
            log.error(f"Failed to save file {file_name}: {e}")
            raise

    @staticmethod
    def get_capabilities_for_added_packages(added_packages: dict[str, Package]) -> dict[str, list[str]]:
        """
        Maps added packages to their capabilities based on their alerts.

        Args:
            added_packages: Dictionary of packages added in new scan

        Returns:
            Dictionary mapping package IDs to their capability lists
        """
        capabilities: dict[str, list[str]] = {}

        for package_id, package in added_packages.items():
            for alert in package.alerts:
                if alert["type"] in Core.ALERT_TYPE_TO_CAPABILITY:
                    value = Core.ALERT_TYPE_TO_CAPABILITY[alert["type"]]

                    if package_id not in capabilities:
                        capabilities[package_id] = [value]
                    elif value not in capabilities[package_id]:
                        capabilities[package_id].append(value)

        return capabilities

    @staticmethod
    def get_new_alerts(
        added_package_alerts: dict[str, list[Issue]],
        removed_package_alerts: dict[str, list[Issue]],
        ignore_readded: bool = True,
    ) -> list[Issue]:
        """
        Find alerts that are new or changed between added and removed packages.

        Args:
            added_package_alerts: Dictionary of alerts from packages that were added
            removed_package_alerts: Dictionary of alerts from packages that were removed
            ignore_readded: If True, don't report alerts that were both removed and added

        Returns:
            List of newly found alerts
        """
        findings = Core._consolidate_reportable_alerts(
            alert
            for key, alerts in added_package_alerts.items()
            for alert in alerts
            if not ignore_readded or alert not in removed_package_alerts.get(key, ())
        )
        return list(findings.values())

    @staticmethod
    def get_unchanged_alerts(unchanged_package_alerts: dict[str, list[Issue]]) -> list[Issue]:
        """
        Extract all alerts from unchanged packages that are errors or warnings.

        This is used for --strict-blocking mode to identify existing violations
        that should cause builds to fail.

        Args:
            unchanged_package_alerts: Dictionary of alerts from packages that didn't change

        Returns:
            List of all error/warning alerts from unchanged packages
        """
        findings = Core._consolidate_reportable_alerts(
            alert for alerts in unchanged_package_alerts.values() for alert in alerts
        )
        return list(findings.values())

    @staticmethod
    def _consolidate_reportable_alerts(alerts: Iterable[Issue]) -> dict[tuple[str, str, str, str], Issue]:
        """Keep the strongest reportable action for each finding across manifests and scan results."""
        findings: dict[tuple[str, str, str, str], Issue] = {}
        after_ignore: dict[tuple[str, str, str, str], str] = {}
        for alert in alerts:
            if alert.error or alert.warn:
                key = alert.consolidation_key()
                previous = findings.get(key)
                if previous is None or (alert.error and not previous.error):
                    findings[key] = alert
                action = getattr(alert, "action_after_pull_request_ignore", None)
                if Dedupe.action_rank(action) > Dedupe.action_rank(after_ignore.get(key)):
                    after_ignore[key] = action
        for key, action in after_ignore.items():
            findings[key].action_after_pull_request_ignore = action
        return findings

    @staticmethod
    def get_removed_alerts(removed_package_alerts: dict[str, list[Issue]]) -> list[Issue]:
        """
        Extract all alerts from removed packages.

        This is mainly for informational purposes - to show alerts that were removed.

        Args:
            removed_package_alerts: Dictionary of alerts from packages that were removed

        Returns:
            List of all alerts from removed packages
        """
        alerts: list[Issue] = []
        consolidated_alerts = set()

        for alert_key in removed_package_alerts:
            for alert in removed_package_alerts[alert_key]:
                finding_key = alert.consolidation_key()

                if finding_key not in consolidated_alerts:
                    alerts.append(alert)
                    consolidated_alerts.add(finding_key)

        return alerts
