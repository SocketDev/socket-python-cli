import os
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

from socketdev.core.issues import AllIssues

from socketsecurity import __version__
from socketsecurity.retired_api_token import reject_retired_api_token

default_exclude_dirs = {
    "node_modules",
    "bower_components",
    "jspm_packages",  # JS/TS
    "__pycache__",
    ".venv",
    "venv",
    "build",
    "dist",  # Python
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "*.egg-info",
    "vendor",
}

# Subset of default_exclude_dirs that hold installed JS/TS modules. Re-included as a group
# by --include-module-folders (see CliConfig.include_module_folders).
module_folder_dirs = {"node_modules", "bower_components", "jspm_packages"}


@dataclass
class SocketConfig:
    api_key: str
    api_url: str = os.getenv("BASE_API_URL", "https://api.socket.dev/v0")
    timeout: int = 1200
    allow_unverified_ssl: bool = False
    org_id: str | None = None
    org_slug: str | None = None
    full_scan_path: str | None = None
    repository_path: str | None = None
    repo_visibility: str | None = "private"
    all_issues: Optional["AllIssues"] = None
    excluded_dirs: set[str] = field(default_factory=lambda: default_exclude_dirs)
    excluded_ecosystems: list[str] = field(default_factory=list)
    version: str = __version__

    def __post_init__(self):
        """Validate configuration after initialization"""
        if not self.api_key:
            raise ValueError("API key is required")

        reject_retired_api_token(self.api_key)

        if self.timeout <= 0:
            raise ValueError("Timeout must be a positive integer")

        self._validate_api_url(self.api_url)

        # Initialize AllIssues if None
        if self.all_issues is None:
            self.all_issues = AllIssues()

    @staticmethod
    def _validate_api_url(url: str) -> None:
        """Validate that the API URL is a valid HTTPS URL"""
        try:
            parsed = urlparse(url)
            if not all([parsed.scheme, parsed.netloc]):
                raise ValueError("Invalid URL format")
            if parsed.scheme != "https" and os.getenv("RUN_ENVIRONMENT", "prod") != "dev":
                raise ValueError("API URL must use HTTPS")
        except Exception as e:
            raise ValueError(f"Invalid API URL: {e!s}") from e

    def update_org_details(self, org_id: str, org_slug: str) -> None:
        """Update organization details and related paths"""
        self.org_id = org_id
        self.org_slug = org_slug
        base_path = f"orgs/{org_slug}"
        self.full_scan_path = f"{base_path}/full-scans"
        self.repository_path = f"{base_path}/repos"
