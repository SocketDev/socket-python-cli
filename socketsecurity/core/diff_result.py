from dataclasses import dataclass

from socketdev.fullscans import DiffArtifacts

from socketsecurity.core.classes import Package


@dataclass
class DiffScanResult:
    artifacts: DiffArtifacts
    diff_scan_id: str | None


@dataclass
class PackageComparisonResult:
    added_packages: dict[str, Package]
    removed_packages: dict[str, Package]
    packages: dict[str, Package]
    diff_scan_id: str | None


def create_diff_scan_result(artifacts: dict[str, object], diff_scan_id: str | None) -> DiffScanResult:
    return DiffScanResult(
        artifacts=DiffArtifacts.from_dict(
            {key: artifacts.get(key) or [] for key in ("added", "removed", "unchanged", "replaced", "updated")}
        ),
        diff_scan_id=diff_scan_id,
    )
