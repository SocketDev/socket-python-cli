import json
import logging
from dataclasses import dataclass, field
from typing import TypedDict

from socketdev.fullscans import (
    FullScanMetadata,
    SocketAlert,
    SocketArtifact,
    SocketArtifactLink,
    SocketManifestReference,
    SocketScore,
)

log = logging.getLogger("socketdev")

# Ecosystems whose package pages cannot be addressed by name alone. A Maven
# coordinate is a groupId plus an artifactId; with no namespace the URL collapses to
# one path segment that cannot be split back into two, and the page does not resolve.
NAMESPACE_REQUIRED_TYPES = frozenset({"maven"})

# Alert props that name a vulnerability advisory, in the order Issue.advisory_id
# reads them. Alerts reach Issue.props from several sources, so both spellings
# appear; "cve" is the older field name.
ADVISORY_ID_PROPS = ("ghsaId", "ghsa_id", "cveId", "cve_id", "cve")

__all__ = [
    "Alert",
    "Comment",
    "Diff",
    "FullScan",
    "Issue",
    "Package",
    "Purl",
    "Report",
    "Repository",
    "Score",
    "YamlFile",
]


class Report:
    """Represents a Socket Security scan report for a repository."""

    branch: str
    commit: str
    id: str
    pull_requests: list
    url: str
    repo: str
    processed: bool
    owner: str
    created_at: str
    sbom: list

    def __init__(self, **kwargs):
        self.sbom = []
        if kwargs:
            for key, value in kwargs.items():
                setattr(self, key, value)
        if not hasattr(self, "processed"):
            self.processed = False
        if hasattr(self, "pull_requests") and self.pull_requests is not None:
            self.pull_requests = json.loads(str(self.pull_requests))

    def __str__(self):
        return json.dumps(self.__dict__)


class Score:
    """
    Represents Socket Security scores for a package or repository.

    All scores are normalized to 0-100 range, converting from 0-1 if needed.
    """

    supplyChain: float
    quality: float
    maintenance: float
    license: float
    overall: float
    vulnerability: float

    def __init__(self, **kwargs):
        if kwargs:
            for key, value in kwargs.items():
                setattr(self, key, value)
        for score_name in self.__dict__:
            score = getattr(self, score_name)
            if score <= 1:
                score = score * 100
                setattr(self, score_name, score)

    def __str__(self):
        return json.dumps(self.__dict__)

    def to_dict(self) -> dict:
        """
        Convert Score object to dictionary with default values.

        Returns:
            Dictionary containing all score values, defaulting to 0 if not set
        """
        return {
            "supplyChain": self.supplyChain if hasattr(self, "supplyChain") else 0,
            "quality": self.quality if hasattr(self, "quality") else 0,
            "maintenance": self.maintenance if hasattr(self, "maintenance") else 0,
            "license": self.license if hasattr(self, "license") else 0,
            "overall": self.overall if hasattr(self, "overall") else 0,
            "vulnerability": self.vulnerability if hasattr(self, "vulnerability") else 0,
        }


class AlertCounts(TypedDict):
    """Type definition for counting alerts by severity level."""

    critical: int
    high: int
    middle: int
    low: int


@dataclass(kw_only=True)
class Package:
    """
    Represents a package detected in a Socket Security scan.

    Inherits from SocketArtifactLink to maintain connection to dependency tree.
    Adds additional fields for package-specific information.
    """

    # Common properties from both artifact types
    type: str
    name: str
    version: str
    release: str | None = None
    diffType: str | None = None
    id: str
    author: list[str] = field(default_factory=list)
    score: SocketScore
    alerts: list[SocketAlert]
    size: int | None = None
    license: str | None = None
    namespace: str | None = None
    topLevelAncestors: list[str] | None = None
    direct: bool | None = False
    manifestFiles: list[SocketManifestReference] | None = None
    dependencies: list[str] | None = None
    artifact: SocketArtifactLink | None = None

    # Package-specific fields
    license_text: str = ""
    purl: str = ""
    transitives: int = 0
    url: str = ""

    # Artifact-specific fields
    licenseDetails: list | None = None
    licenseAttrib: list | None = None

    @staticmethod
    def normalize_type(package_type) -> str:
        """
        Unwraps the SDK's str-backed SocketPURL_Type enum to its value.

        str(SocketPURL_Type.MAVEN) is "SocketPURL_Type.MAVEN", not "maven", so any
        enum member reaching an f-string leaks the class name into user-facing output.
        """
        return getattr(package_type, "value", package_type)

    @staticmethod
    def socket_url(package_type, namespace: str | None, name: str, version: str) -> str:
        """
        Builds the socket.dev package overview URL for a package.

        Namespace and name are separate path segments, the same form purl strings use.

        Args:
            package_type: Ecosystem, as a string or SocketPURL_Type member
            namespace: Package namespace (Maven groupId, npm scope), if any
            name: Package name
            version: Package version

        Returns:
            Package overview URL on socket.dev
        """
        package_type = Package.normalize_type(package_type)
        namespace = (namespace or "").strip("/")
        if not namespace and package_type in NAMESPACE_REQUIRED_TYPES:
            # The link is still emitted so the finding reports, but it cannot resolve.
            log.warning(
                f"{package_type} package {name}@{version} has no namespace, so its "
                "Socket link collapses to a single path segment and will not resolve"
            )
        package_path = "/".join(part for part in (namespace, name) if part)
        return f"https://socket.dev/{package_type}/package/{package_path}/overview/{version}"

    @classmethod
    def from_socket_artifact(cls, data: dict) -> "Package":
        """
        Create a Package from a SocketArtifact dictionary.

        Args:
            data: Dictionary containing SocketArtifact data

        Returns:
            New Package instance
        """
        package_type = Package.normalize_type(data["type"])
        namespace = (data.get("namespace") or "").strip("/")
        package_path = "/".join(part for part in (namespace, data["name"]) if part)
        purl = f"{package_type}/{package_path}@{data['version']}"
        url = Package.socket_url(package_type, namespace, data["name"], data["version"])
        return cls(
            id=data["id"],
            name=data["name"],
            version=data["version"],
            type=package_type,
            release=data.get("release"),
            diffType=data.get("diffType"),
            score=data["score"],
            alerts=data["alerts"],
            author=data.get("author", []),
            size=data.get("size"),
            license=data.get("license"),
            topLevelAncestors=data["topLevelAncestors"],
            direct=data.get("direct", False),
            manifestFiles=data.get("manifestFiles", []),
            dependencies=data.get("dependencies"),
            artifact=data.get("artifact"),
            purl=purl,
            url=url,
            namespace=namespace or None,
        )

    @classmethod
    def from_diff_artifact(cls, data: dict) -> "Package":
        """
        Create a Package from a DiffArtifact dictionary.

        Args:
            data: Dictionary containing DiffArtifact data

        Returns:
            New Package instance

        Raises:
            ValueError: If reference data cannot be found in DiffArtifact
        """
        diff_type = data.get("diffType")
        if hasattr(diff_type, "value"):
            diff_type = diff_type.value

        # Newer API responses may provide flattened diff artifacts without refs.
        if "topLevelAncestors" in data or (not data.get("head") and not data.get("base")):
            return cls(
                id=data["id"],
                name=data["name"],
                version=data["version"],
                type=data["type"],
                score=data.get("score") or data.get("scores") or {},
                alerts=data.get("alerts", []),
                author=data.get("author", []),
                size=data.get("size"),
                license=data.get("license"),
                topLevelAncestors=data.get("topLevelAncestors", []),
                direct=data.get("direct", True),
                manifestFiles=data.get("manifestFiles", []),
                dependencies=data.get("dependencies"),
                artifact=data.get("artifact"),
                namespace=data.get("namespace"),
                release=data.get("release"),
                diffType=diff_type,
            )

        ref = None
        if diff_type in ["added", "updated", "unchanged"] and data.get("head"):
            ref = data["head"][0]
        elif diff_type in ["removed", "replaced"] and data.get("base"):
            ref = data["base"][0]

        if not ref:
            raise ValueError("Could not find reference data in DiffArtifact")

        return cls(
            id=data["id"],
            name=data["name"],
            version=data["version"],
            type=data["type"],
            score=data.get("score") or data.get("scores") or {},
            alerts=data.get("alerts", []),
            author=data.get("author", []),
            size=data.get("size"),
            license=data.get("license"),
            topLevelAncestors=ref["topLevelAncestors"],
            direct=ref.get("direct", False),
            manifestFiles=ref.get("manifestFiles", []),
            dependencies=ref.get("dependencies"),
            artifact=ref.get("artifact"),
            namespace=data.get("namespace"),
            release=ref.get("release", None),
            diffType=ref.get("diffType", diff_type),
        )


class Issue:  # noqa: PLW1641
    pkg_type: str
    pkg_name: str
    pkg_version: str
    category: str
    type: str
    severity: str
    pkg_id: str
    props: dict
    key: str
    error: bool
    warn: bool
    ignore: bool
    monitor: bool
    description: str
    title: str
    emoji: str
    next_step_title: str
    suggestion: str
    introduced_by: list
    manifests: str
    url: str
    purl: str
    # The package's own manifest files, independent of how it was introduced. A
    # transitive package whose ancestors are absent from the scan has no
    # introduced_by chain, but its manifest is still known.
    manifest_files: list
    direct: bool
    # Set only when the API sent one, so an Issue without it compares and
    # serializes as before.
    action_after_pull_request_ignore: str
    api_action: str | None = None

    def __init__(self, **kwargs):  # noqa: C901
        if kwargs:
            for key, value in kwargs.items():
                setattr(self, key, value)

        if hasattr(self, "created_at"):
            self.created_at = self.created_at.removesuffix(" (Coordinated Universal Time)")
        if not hasattr(self, "manifest_files"):
            self.manifest_files = []
        if not hasattr(self, "direct"):
            self.direct = False
        if not hasattr(self, "manifests"):
            self.manifests = ""
        if not hasattr(self, "suggestion"):
            self.suggestion = ""
        if not hasattr(self, "introduced_by"):
            self.introduced_by = []
        else:
            for item in self.introduced_by:
                _pkg, manifest = item
                self.manifests += f"{manifest};"
            self.manifests = self.manifests.rstrip(";")
        if not hasattr(self, "error"):
            self.error = False
        if not hasattr(self, "warn"):
            self.warn = False
        if not hasattr(self, "monitor"):
            self.monitor = False
        if not hasattr(self, "ignore"):
            self.ignore = False

    def package_name_with_namespace(self) -> str:
        """Read the name from the CLI's `[namespace/]name@version` coordinate."""
        name, _, _ = (getattr(self, "purl", "") or "").rpartition("@")
        if name and not name.startswith("pkg:"):
            return name
        return self.pkg_name

    def advisory_id(self) -> str:
        """The preferred GHSA or CVE identifier, upper-cased, or "".

        This priority is not alias resolution. GHSA-only and CVE-only records
        remain distinct without an upstream alias mapping; guessing from their
        package and alert type could suppress a different vulnerability.
        """
        props = getattr(self, "props", None) or {}
        for prop_name in ADVISORY_ID_PROPS:
            value = props.get(prop_name)
            if isinstance(value, (list, tuple)):
                value = next((v for v in value if isinstance(v, str) and v.strip()), "")
            if isinstance(value, str) and value.strip():
                return value.strip().upper()
        return ""

    def advisory_ids(self) -> list[str]:
        """Return distinct advisory IDs for display, using the API spelling and GHSA first."""
        props = getattr(self, "props", None) or {}
        ids: list[str] = []
        seen = set()
        for prop_name in ADVISORY_ID_PROPS:
            values = props.get(prop_name)
            if isinstance(values, str):
                values = [values]
            elif not isinstance(values, (list, tuple)):
                continue
            for raw_value in values:
                if not isinstance(raw_value, str) or not raw_value.strip():
                    continue
                value = raw_value.strip()
                if value.upper() in seen:
                    continue
                seen.add(value.upper())
                ids.append(value)
        return ids

    def consolidation_key(self) -> tuple[str, str, str, str]:
        """Identity used to collapse repeat sightings of one finding into one alert.

        The same alert arrives once per manifest that pulls the package in, so the
        key leaves manifest details out. It keeps the advisory ID because every CVE
        of a given severity on a package shares one alert type (``criticalCVE``,
        ``cve`` and so on): without it, a package's second advisory would be dropped,
        and with it any blocking action that advisory carried. It keeps the
        ecosystem because ``purl`` holds only name and version.
        """
        return (
            getattr(self, "pkg_type", "") or "",
            getattr(self, "purl", "") or "",
            getattr(self, "type", "") or "",
            self.advisory_id(),
        )

    def kept_action_after_pull_request_ignore(self) -> str | None:
        """The action an ignore comment leaves on this alert, or None when it removes it."""
        action = getattr(self, "action_after_pull_request_ignore", None)
        return action if action in ("error", "warn") else None

    def __str__(self):
        return json.dumps(self.to_dict())

    def to_dict(self) -> dict[str, object]:
        result = dict(self.__dict__)
        result.pop("api_action", None)
        return result

    def __eq__(self, other):
        if not isinstance(other, Issue):
            return NotImplemented
        return self.to_dict() == other.to_dict()


class YamlFile:
    """
    Represents a YAML configuration file with associated alerts.

    Stores metadata about the file and any security alerts found during scanning.
    """

    path: str
    name: str
    team: list
    module: list
    production: bool
    pii: bool
    alerts: dict
    error_ids: list

    def __init__(self, **kwargs):
        self.alerts = {}
        self.error_ids = []

        if kwargs:
            for key, value in kwargs.items():
                setattr(self, key, value)

    def __str__(self):
        alerts = {}
        for issue_key in self.alerts:
            issue: Issue
            issue = self.alerts[issue_key]["issue"]
            manifests = self.alerts[issue_key]["manifests"]
            new_alert = {"issue": json.loads(str(issue)), "manifests": manifests}
            alerts[issue_key] = new_alert

        dump_object = self
        dump_object.alerts = alerts
        return json.dumps(dump_object.__dict__)


class Alert:
    """Represents a security alert with its type, severity, and associated properties."""

    key: str
    type: str
    severity: str
    category: str
    props: dict

    def __init__(self, **kwargs):
        if kwargs:
            for key, value in kwargs.items():
                setattr(self, key, value)
        if not hasattr(self, "props"):
            self.props = {}

    def __str__(self):
        return json.dumps(self.__dict__)


class FullScan(FullScanMetadata):
    """
    Represents a complete Socket Security scan of a repository.

    Inherits from FullScanMetadata and adds fields for SBOM artifacts and package data.
    """

    sbom_artifacts: list[SocketArtifact]
    packages: dict[str, Package]

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        if not hasattr(self, "sbom_artifacts"):
            self.sbom_artifacts = []
        if not hasattr(self, "packages"):
            self.packages = {}

    def __str__(self):
        return json.dumps(self.__dict__)


class Repository:
    """Represents a source code repository with its metadata and scan results."""

    id: str
    created_at: str
    updated_at: str
    head_full_scan_id: str
    name: str
    description: str
    homepage: str
    visibility: str
    archived: bool
    default_branch: str

    def __init__(self, **kwargs):
        if kwargs:
            for key, value in kwargs.items():
                setattr(self, key, value)

    def __str__(self):
        return json.dumps(self.__dict__)


class Purl:
    """
    Represents a Package URL (PURL) with extended metadata.

    Includes package identification, authorship, and dependency information.
    """

    id: str
    name: str
    version: str
    ecosystem: str
    direct: bool
    author: list
    size: int
    transitives: int
    introduced_by: list
    capabilities: list[str]
    is_new: bool
    author_url: str
    url: str
    purl: str
    scores: dict[str, int]

    def __init__(self, **kwargs):
        if kwargs:
            for key, value in kwargs.items():
                setattr(self, key, value)
        if not hasattr(self, "introduced_by"):
            self.new_packages = []
        if not hasattr(self, "capabilities"):
            self.capabilities = []
        if not hasattr(self, "is_new"):
            self.is_new = False
        if not hasattr(self, "scores") or self.scores is None:
            self.scores = {}
        self.author_url = Purl.generate_author_data(self.author, self.ecosystem)

    @staticmethod
    def generate_author_data(authors: list, ecosystem: str) -> str:
        """
        Creates markdown-formatted links to author profiles.

        Args:
            authors: List of author names
            ecosystem: Package ecosystem (npm, pypi, etc.)

        Returns:
            Comma-separated string of markdown links to author profiles
        """
        authors_str = ""
        for author in authors:
            author_url = f"https://socket.dev/{ecosystem}/user/{author}"
            authors_str += f"[{author}]({author_url}),"
        return authors_str.rstrip(",")

    def __str__(self):
        return json.dumps(self.__dict__)

    def to_dict(self) -> dict:
        """
        Convert Purl object to a dictionary representation.

        Returns:
            Dictionary containing all Purl attributes
        """
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "direct": self.direct,
            "author": self.author,
            "size": self.size,
            "transitives": self.transitives,
            "introduced_by": self.introduced_by,
            "capabilities": self.capabilities,
            "is_new": self.is_new,
            "author_url": self.author_url,
            "url": self.url,
            "purl": self.purl,
        }


class Diff:
    """
    Represents differences between two Socket Security scans.

    Tracks changes in packages, capabilities, and security alerts between scans.
    """

    new_packages: list[Purl]
    updated_packages: list[Purl]
    removed_packages: list[Purl]
    replaced_packages: list[Purl]
    packages: dict[str, Package]
    new_capabilities: dict[str, list[str]]
    new_alerts: list[Issue]
    unchanged_alerts: list[Issue]
    removed_alerts: list[Issue]
    id: str
    sbom: str
    report_url: str | None
    diff_url: str | None
    old_scan_url: str | None
    new_scan_url: str | None
    new_scan_id: str | None
    old_scan_id: str | None
    diff_scan_id: str | None
    is_full_scan: bool
    alerts_fetched: bool

    def __init__(self, **kwargs):  # noqa: C901
        if kwargs:
            for key, value in kwargs.items():
                setattr(self, key, value)
        if not hasattr(self, "new_packages"):
            self.new_packages = []
        if not hasattr(self, "updated_packages"):
            self.updated_packages = []
        if not hasattr(self, "removed_packages"):
            self.removed_packages = []
        if not hasattr(self, "replaced_packages"):
            self.replaced_packages = []
        if not hasattr(self, "new_alerts"):
            self.new_alerts = []
        if not hasattr(self, "unchanged_alerts"):
            self.unchanged_alerts = []
        if not hasattr(self, "removed_alerts"):
            self.removed_alerts = []
        if not hasattr(self, "new_capabilities"):
            self.new_capabilities = {}
        if not hasattr(self, "is_full_scan"):
            self.is_full_scan = False
        if not hasattr(self, "alerts_fetched"):
            self.alerts_fetched = False
        if not hasattr(self, "new_scan_id"):
            self.new_scan_id = None
        if not hasattr(self, "old_scan_id"):
            self.old_scan_id = None
        if not hasattr(self, "diff_scan_id"):
            self.diff_scan_id = None
        if not hasattr(self, "old_scan_url"):
            self.old_scan_url = None
        if not hasattr(self, "new_scan_url"):
            self.new_scan_url = None

    def set_scan_ids(
        self,
        new_scan_id: str,
        *,
        old_scan_id: str | None = None,
        diff_scan_id: str | None = None,
    ) -> None:
        self.id = new_scan_id
        self.new_scan_id = new_scan_id
        self.old_scan_id = old_scan_id
        self.diff_scan_id = diff_scan_id

    def __str__(self):
        return json.dumps(self.__dict__)

    def to_dict(self) -> dict:
        """
        Convert Diff object to a dictionary representation.

        Returns:
            Dictionary containing all Diff attributes with nested objects converted
        """
        return {
            "new_packages": [p.to_dict() for p in self.new_packages],
            "updated_packages": [p.to_dict() for p in self.updated_packages],
            "new_capabilities": self.new_capabilities,
            "removed_packages": [p.to_dict() for p in self.removed_packages],
            "replaced_packages": [p.to_dict() for p in self.replaced_packages],
            "new_alerts": [alert.to_dict() for alert in self.new_alerts],
            "unchanged_alerts": [alert.to_dict() for alert in self.unchanged_alerts]
            if hasattr(self, "unchanged_alerts")
            else [],
            "removed_alerts": [alert.to_dict() for alert in self.removed_alerts]
            if hasattr(self, "removed_alerts")
            else [],
            "id": self.id,
            "sbom": self.sbom if hasattr(self, "sbom") else [],
            "packages": {k: v.to_dict() for k, v in self.packages.items()} if hasattr(self, "packages") else {},
            "report_url": self.report_url if hasattr(self, "report_url") else None,
            "diff_url": self.diff_url if hasattr(self, "diff_url") else None,
        }


class Comment:
    """Represents a GitHub comment with its metadata and content."""

    url: str
    html_url: str
    issue_url: str
    id: int
    node_id: str
    user: dict
    created_at: str
    updated_at: str
    author_association: str
    body: str
    body_list: list
    reactions: dict
    performed_via_github_app: dict

    def __init__(self, **kwargs):
        if kwargs:
            for key, value in kwargs.items():
                setattr(self, key, value)

    def __str__(self):
        return json.dumps(self.__dict__)
