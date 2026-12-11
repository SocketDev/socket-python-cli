import json
import logging
import re
import uuid
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Optional

from mdutils import MdUtils
from prettytable import PrettyTable

from socketsecurity.core.classes import Diff, Issue, Purl

log = logging.getLogger("socketcli")

# Public advisory pages for the IDs shown in PR/MR comments, keyed by the ID's
# canonical shape. The GitLab security report links the same two sites.
ADVISORY_LINK_BASES = (
    (re.compile(r"^GHSA(-[0-9a-z]{4}){3}$", re.IGNORECASE), "https://github.com/advisories/"),
    (re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE), "https://nvd.nist.gov/vuln/detail/"),
)

class Messages:

    @staticmethod
    def get_patched_version(alert: Issue) -> str:
        """Return the first patched version exposed by an alert, if any."""
        props = getattr(alert, "props", {}) or {}
        value = props.get("firstPatchedVersionIdentifier")
        return str(value) if value not in (None, "") else ""

    @staticmethod
    def map_severity_to_sarif(severity: str) -> str:
        """
        Map Socket severity levels to SARIF levels (GitHub code scanning).

        'low' -> 'note'
        'medium' or 'middle' -> 'warning'
        'high' or 'critical' -> 'error'
        """
        severity_mapping = {
            "low": "note",
            "medium": "warning",
            "middle": "warning",  # older data might say "middle"
            "high": "error",
            "critical": "error",
        }
        return severity_mapping.get(severity.lower(), "note")

    @staticmethod
    def get_manifest_file_url(diff: Diff, manifest_path: str, config=None) -> str:
        """
        Generate proper URL for manifest file based on the repository type and diff URL.
        
        :param diff: Diff object containing diff_url and report_url
        :param manifest_path: Path to the manifest file (can contain multiple files separated by ';')
        :param config: Configuration object to determine SCM type
        :return: Properly formatted URL for the manifest file
        """
        if not manifest_path:
            return ""
        
        # Handle multiple manifest files separated by ';' - use the first one
        first_manifest = manifest_path.split(';')[0] if ';' in manifest_path else manifest_path
        
        # Clean up the manifest path - remove build agent paths and normalize
        clean_path = first_manifest
        
        # Remove common build agent path prefixes
        prefixes_to_remove = [
            'opt/buildagent/work/',
            '/opt/buildagent/work/',
            'home/runner/work/',
            '/home/runner/work/',
        ]
        
        for prefix in prefixes_to_remove:
            if clean_path.startswith(prefix):
                # Find the part after the build ID (usually a hash)
                parts = clean_path[len(prefix):].split('/', 2)
                if len(parts) >= 3:
                    clean_path = parts[2]  # Take everything after build ID and repo name
                break
        
        # Remove leading slashes
        clean_path = clean_path.lstrip('/')
        
        # diff.diff_url points at Socket, not the SCM, so only config decides.
        scm_type = "api"
        if config and hasattr(config, 'scm'):
            scm_type = config.scm.lower()
        
        # Generate URL based on SCM type using config information
        # NEVER use diff.diff_url for SCM URLs - those are Socket URLs for "View report" links
        repository_url = getattr(config, 'repository_url', None) if config else None
        if repository_url and scm_type in ("github", "gitlab", "bitbucket"):
            branch = getattr(config, 'branch', None) or 'main'
            blob_path = {"github": "blob", "gitlab": "-/blob", "bitbucket": "src"}[scm_type]
            return f"{repository_url}/{blob_path}/{branch}/{clean_path}"

        # Fallback to Socket file view for API or unknown repository types
        if hasattr(diff, 'report_url') and diff.report_url:
            # Strip leading slash and URL encode for Socket dashboard
            socket_path = clean_path.lstrip('/')
            encoded_path = socket_path.replace('/', '%2F')
            return f"{diff.report_url}?tab=files&file={encoded_path}"
        
        return ""

    @staticmethod
    def find_line_in_file(packagename: str, packageversion: str, manifest_file: str) -> tuple:
        """
        Finds the line number and snippet of code for the given package/version in a manifest file.
        Returns a 2-tuple: (line_number, snippet_or_message).

        Supports:
          1) JSON-based manifest files (package-lock.json, Pipfile.lock, composer.lock)
             - Locates a dictionary entry with the matching package & version
             - Searches the raw text for the key
          2) Text-based (requirements.txt, package.json, yarn.lock, pnpm-lock.yaml, etc.)
             - Uses regex patterns to detect a match line by line
        """
        file_type = Path(manifest_file).name
        log.debug("Processing file for line lookup: %s", manifest_file)

        if file_type in ["package-lock.json", "Pipfile.lock", "composer.lock"]:
            try:
                with open(manifest_file, "r", encoding="utf-8") as f:
                    raw_text = f.read()
                log.debug("Read %d characters from %s", len(raw_text), manifest_file)
                data = json.loads(raw_text)
                packages_dict = (
                    data.get("packages")
                    or data.get("default")
                    or data.get("dependencies")
                    or {}
                )
                log.debug("Found package keys in %s: %s", manifest_file, list(packages_dict.keys()))
                found_key = None
                found_info = None
                for key, value in packages_dict.items():
                    if key.endswith(packagename) and "version" in value:
                        if value["version"] == packageversion:
                            found_key = key
                            found_info = value
                            break
                if found_key and found_info:
                    needle_key = f'"{found_key}":'
                    lines = raw_text.splitlines()
                    log.debug("Total lines in %s: %d", manifest_file, len(lines))
                    for i, line in enumerate(lines, start=1):
                        if needle_key in line:
                            log.debug("Found match at line %d in %s: %s", i, manifest_file, line.strip())
                            return i, line.strip()
                    return 1, f'"{found_key}": {found_info}'
                else:
                    return 1, f"{packagename} {packageversion} (not found in {manifest_file})"
            except (FileNotFoundError, json.JSONDecodeError) as e:
                log.error("Error reading %s: %s", manifest_file, e)
                return 1, f"Error reading {manifest_file}"

        # For pnpm-lock.yaml, use a special regex pattern.
        if file_type.lower() == "pnpm-lock.yaml":
            searchstring = rf'^\s*/{re.escape(packagename)}/{re.escape(packageversion)}:'
        else:
            search_patterns = {
                "package.json":         rf'"{packagename}":\s*"[\^~]?{re.escape(packageversion)}"',
                "yarn.lock":            rf'{packagename}@{packageversion}',
                "requirements.txt":     rf'^{re.escape(packagename)}\s*(?:==|===|!=|>=|<=|~=|\s+)?\s*{re.escape(packageversion)}(?:\s*;.*)?$',
                "pyproject.toml":       rf'{packagename}\s*=\s*"{re.escape(packageversion)}"',
                "Pipfile":              rf'"{packagename}"\s*=\s*"{re.escape(packageversion)}"',
                "go.mod":               rf'require\s+{re.escape(packagename)}\s+{re.escape(packageversion)}',
                "go.sum":               rf'{re.escape(packagename)}\s+{re.escape(packageversion)}',
                "pom.xml":              rf'<artifactId>{re.escape(packagename)}</artifactId>\s*<version>{re.escape(packageversion)}</version>',
                "build.gradle":         rf'implementation\s+"{re.escape(packagename)}:{re.escape(packageversion)}"',
                "Gemfile":              rf'gem\s+"{re.escape(packagename)}",\s*"{re.escape(packageversion)}"',
                "Gemfile.lock":         rf'\s+{re.escape(packagename)}\s+\({re.escape(packageversion)}\)',
                ".csproj":              rf'<PackageReference\s+Include="{re.escape(packagename)}"\s+Version="{re.escape(packageversion)}"\s*/>',
                ".fsproj":              rf'<PackageReference\s+Include="{re.escape(packagename)}"\s+Version="{re.escape(packageversion)}"\s*/>',
                "paket.dependencies":   rf'nuget\s+{re.escape(packagename)}\s+{re.escape(packageversion)}',
                "Cargo.toml":           rf'{re.escape(packagename)}\s*=\s*"{re.escape(packageversion)}"',
                "build.sbt":            rf'"{re.escape(packagename)}"\s*%\s*"{re.escape(packageversion)}"',
                "Podfile":              rf'pod\s+"{re.escape(packagename)}",\s*"{re.escape(packageversion)}"',
                "Package.swift":        rf'\.package\(name:\s*"{re.escape(packagename)}",\s*url:\s*".*?",\s*version:\s*"{re.escape(packageversion)}"\)',
                "mix.exs":              rf'\{{:{re.escape(packagename)},\s*"{re.escape(packageversion)}"\}}',
                "composer.json":        rf'"{re.escape(packagename)}":\s*"{re.escape(packageversion)}"',
                "conanfile.txt":        rf'{re.escape(packagename)}/{re.escape(packageversion)}',
                "vcpkg.json":           rf'"{re.escape(packagename)}":\s*"{re.escape(packageversion)}"',
            }
            searchstring = search_patterns.get(file_type, rf'{re.escape(packagename)}.*{re.escape(packageversion)}')

        log.debug("Using search pattern for %s: %s", file_type, searchstring)
        try:
            with open(manifest_file, 'r', encoding="utf-8") as file:
                lines = [line.rstrip("\n") for line in file]
                log.debug("Total lines in %s: %d", manifest_file, len(lines))
                for line_number, line_content in enumerate(lines, start=1):
                    line_main = line_content.split(";", 1)[0].strip()
                    if re.search(searchstring, line_main, re.IGNORECASE):
                        log.debug("Match found at line %d in %s: %s", line_number, manifest_file, line_content.strip())
                        return line_number, line_content.strip()
        except FileNotFoundError:
            return 1, f"{manifest_file} not found"
        except Exception as e:
            return 1, f"Error reading {manifest_file}: {e}"

        return 1, f"{packagename} {packageversion} (not found)"

    @staticmethod
    def get_manifest_type_url(manifest_file: str, pkg_name: str, pkg_version: str) -> str:
        """
        Determine the correct URL path based on the manifest file type.
        """
        manifest_to_url_prefix = {
            "package.json": "npm",
            "package-lock.json": "npm",
            "yarn.lock": "npm",
            "pnpm-lock.yaml": "npm",
            "requirements.txt": "pypi",
            "pyproject.toml": "pypi",
            "Pipfile": "pypi",
            "go.mod": "go",
            "go.sum": "go",
            "pom.xml": "maven",
            "build.gradle": "maven",
            ".csproj": "nuget",
            ".fsproj": "nuget",
            "paket.dependencies": "nuget",
            "Cargo.toml": "cargo",
            "Gemfile": "rubygems",
            "Gemfile.lock": "rubygems",
            "composer.json": "composer",
            "vcpkg.json": "vcpkg",
        }
        file_type = Path(manifest_file).name
        url_prefix = manifest_to_url_prefix.get(file_type, "unknown")
        return f"https://socket.dev/{url_prefix}/package/{pkg_name}/alerts/{pkg_version}"

    @staticmethod
    def create_security_comment_sarif(diff) -> dict:
        """
        Render each alert at its known manifest locations and identify advisory rules by advisory ID.
        """
        if len(diff.new_alerts) == 0:
            for alert in diff.new_alerts:
                if alert.error:
                    break

        sarif_data = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Socket Security",
                        "informationUri": "https://socket.dev",
                        "rules": []
                    }
                },
                "results": []
            }]
        }

        rules_map = {}
        results_list = []

        for alert in diff.new_alerts:
            pkg_name = alert.pkg_name
            pkg_version = alert.pkg_version
            base_rule_id = f"{pkg_name}=={pkg_version}"
            advisory_id = alert.advisory_id()
            if advisory_id:
                base_rule_id = f"{base_rule_id} {advisory_id}"
            severity = alert.severity

            log.debug("Alert %s - introduced_by: %s, manifests: %s", base_rule_id, alert.introduced_by, getattr(alert, 'manifests', None))
            manifest_files = []
            if alert.introduced_by and isinstance(alert.introduced_by, list):
                for entry in alert.introduced_by:
                    if isinstance(entry, (list, tuple)) and len(entry) >= 2:
                        files = [f.strip() for f in entry[1].split(";") if f.strip()]
                        manifest_files.extend(files)
                    elif isinstance(entry, str):
                        manifest_files.extend([m.strip() for m in entry.split(";") if m.strip()])
            elif hasattr(alert, 'manifests') and alert.manifests:
                manifest_files = [mf.strip() for mf in alert.manifests.split(";") if mf.strip()]
            if not manifest_files:
                manifest_files = [
                    entry["file"] for entry in getattr(alert, "manifest_files", [])
                    if isinstance(entry, dict) and entry.get("file")
                ]

            log.debug("Alert %s - extracted manifest_files: %s", base_rule_id, manifest_files)
            if not manifest_files:
                log.error("Alert %s: No manifest file found; cannot determine file location.", base_rule_id)
                continue

            log.debug("Alert %s - using manifest_files for processing: %s", base_rule_id, manifest_files)

            # Create an individual SARIF result for each manifest file.
            for mf in manifest_files:
                log.debug("Alert %s - Processing manifest file: %s", base_rule_id, mf)
                socket_url = Messages.get_manifest_type_url(mf, pkg_name, pkg_version)
                line_number, line_content = Messages.find_line_in_file(pkg_name, pkg_version, mf)
                if line_number < 1:
                    line_number = 1
                log.debug("Alert %s: Manifest %s, line %d: %s", base_rule_id, mf, line_number, line_content)

                # Create a unique rule id and name by appending the manifest file.
                unique_rule_id = f"{base_rule_id} ({mf})"
                rule_name = f"Alert {base_rule_id} ({mf})"
                props = {}
                if hasattr(alert, 'props') and alert.props:
                    props = alert.props
                suggestion = ''
                if hasattr(alert, 'suggestion'):
                    suggestion = alert.suggestion
                alert_title = ''
                if hasattr(alert, 'title'):
                    alert_title = alert.title
                description = ''
                if hasattr(alert, 'description'):
                    description = alert.description
                short_desc = (f"{props.get('note', '')}<br/><br/>Suggested Action:<br/>{suggestion}"
                              f"<br/><a href=\"{socket_url}\">{socket_url}</a>")
                if advisory_id:
                    short_desc = f"{advisory_id}<br/>{short_desc}"
                full_desc = "{} - {}".format(alert_title, description.replace('\r\n', '<br/>'))

                if unique_rule_id not in rules_map:
                    rules_map[unique_rule_id] = {
                        "id": unique_rule_id,
                        "name": rule_name,
                        "shortDescription": {"text": rule_name},
                        "fullDescription": {"text": full_desc},
                        "helpUri": socket_url,
                        "defaultConfiguration": {
                            "level": Messages.map_severity_to_sarif(severity)
                        },
                    }

                result_obj = {
                    "ruleId": unique_rule_id,
                    "message": {"text": short_desc},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": mf},
                            "region": {
                                "startLine": line_number,
                                "snippet": {"text": line_content},
                            },
                        }
                    }]
                }
                results_list.append(result_obj)

        sarif_data["runs"][0]["tool"]["driver"]["rules"] = list(rules_map.values())
        sarif_data["runs"][0]["results"] = results_list

        return sarif_data

    @staticmethod
    def _normalize_reachability(reachability: str) -> str:
        return str(reachability or "unknown").strip().lower().replace("-", "_").replace(" ", "_")

    @staticmethod
    def _matches_reachability_filter(reachability: str, selector: str, undeterminable: bool = False) -> bool:
        normalized = Messages._normalize_reachability(reachability)
        selected = (selector or "all").strip().lower()

        if selected == "all":
            return True
        if selected == "reachable":
            return normalized == "reachable"

        potential_states = {"unknown", "error", "maybe_reachable", "potentially_reachable"}
        is_potential = normalized in potential_states or undeterminable

        if selected == "potentially":
            return is_potential
        if selected == "reachable-or-potentially":
            return normalized == "reachable" or is_potential

        return True

    @staticmethod
    def create_security_comment_sarif_from_facts(
        components_with_alerts: list,
        reachability_filter: str = "all",
        grouping: str = "instance",
    ) -> dict:
        """
        Create SARIF output directly from reachability facts-derived alerts.

        Args:
            components_with_alerts: Components from convert_to_alerts(...)
            reachability_filter: all|reachable|potentially|reachable-or-potentially
            grouping: instance|alert
        """
        sarif_data = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Socket Security",
                        "informationUri": "https://socket.dev",
                        "rules": []
                    }
                },
                "results": []
            }]
        }

        rules_map = {}
        results_list = []
        grouped_results = {}

        for component in components_with_alerts or []:
            comp_type = component.get("type", "unknown")
            comp_name = component.get("name") or component.get("id") or "unknown-package"
            comp_version = component.get("version") or "unknown-version"

            fallback_uri = f"pkg:{comp_type}/{comp_name}@{comp_version}"
            manifests = component.get("manifestFiles", [])
            manifest_uris = []
            if isinstance(manifests, list):
                for mf in manifests:
                    if isinstance(mf, dict):
                        path = mf.get("path") or mf.get("file") or mf.get("name")
                        if path:
                            manifest_uris.append(str(path))
                    elif isinstance(mf, str):
                        manifest_uris.append(mf)

            if not manifest_uris:
                manifest_uris = [fallback_uri]
            else:
                # Preserve order while removing duplicate manifest entries.
                manifest_uris = list(dict.fromkeys(manifest_uris))

            for alert in component.get("alerts", []):
                props = alert.get("props", {}) or {}
                reachability = Messages._normalize_reachability(props.get("reachability", "unknown"))
                undeterminable = bool(props.get("undeterminableReachability", False))
                if not Messages._matches_reachability_filter(
                    reachability=reachability,
                    selector=reachability_filter,
                    undeterminable=undeterminable,
                ):
                    continue

                vuln_id = props.get("ghsaId") or props.get("cveId") or alert.get("title") or "unknown-vulnerability"
                severity = str(alert.get("severity", "low")).lower()
                if grouping == "alert":
                    rule_id = f"{comp_name}:{vuln_id}"
                    rule_name = f"Reachability alert {vuln_id} in {comp_name}"
                else:
                    rule_id = f"{comp_name}=={comp_version}:{vuln_id}"
                    rule_name = f"Reachability alert {vuln_id} in {comp_name}@{comp_version}"
                socket_url = (
                    props.get("url")
                    or Messages.get_manifest_type_url(manifest_uris[0], comp_name, comp_version)
                )

                if rule_id not in rules_map:
                    rules_map[rule_id] = {
                        "id": rule_id,
                        "name": rule_name,
                        "shortDescription": {"text": rule_name},
                        "fullDescription": {"text": alert.get("title", rule_name)},
                        "helpUri": socket_url,
                        "defaultConfiguration": {
                            "level": Messages.map_severity_to_sarif(severity)
                        },
                    }

                message = (
                    f"Reachability: {reachability}. "
                    f"Suggested Action:<br/>{props.get('range', '')}"
                    f"<br/><a href=\"{socket_url}\">{socket_url}</a>"
                )

                if grouping == "alert":
                    alert_key = props.get("key") or props.get("alertKey") or f"{comp_type}:{comp_name}:{vuln_id}"
                    existing = grouped_results.get(alert_key)
                    if not existing:
                        first_uri = manifest_uris[0]
                        grouped_results[alert_key] = {
                            "ruleId": rule_id,
                            "message": {"text": message},
                            "locations": [{
                                "physicalLocation": {
                                    "artifactLocation": {"uri": first_uri},
                                    "region": {
                                        "startLine": 1,
                                        "snippet": {"text": f"{comp_name}@{comp_version}"}
                                    },
                                }
                            }],
                            "properties": {
                                "reachability": reachability,
                                "reachabilityStates": [reachability],
                                "versions": [str(comp_version)],
                                "manifestUris": list(manifest_uris),
                                "purls": [props.get("purl")] if props.get("purl") else [],
                                "ghsaId": props.get("ghsaId"),
                                "cveId": props.get("cveId"),
                                "source": "socket-facts",
                                "socketAlertKey": alert_key,
                            }
                        }
                    else:
                        states = set(existing["properties"].get("reachabilityStates", []))
                        states.add(reachability)
                        existing["properties"]["reachabilityStates"] = sorted(states)

                        versions = set(existing["properties"].get("versions", []))
                        versions.add(str(comp_version))
                        existing["properties"]["versions"] = sorted(versions)

                        uris = set(existing["properties"].get("manifestUris", []))
                        uris.update(manifest_uris)
                        existing["properties"]["manifestUris"] = sorted(uris)

                        purls = set(existing["properties"].get("purls", []))
                        if props.get("purl"):
                            purls.add(props.get("purl"))
                        existing["properties"]["purls"] = sorted(purls)
                else:
                    for uri in manifest_uris:
                        results_list.append({
                            "ruleId": rule_id,
                            "message": {"text": message},
                            "locations": [{
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {
                                        "startLine": 1,
                                        "snippet": {"text": f"{comp_name}@{comp_version}"}
                                    },
                                }
                            }],
                            "properties": {
                                "reachability": reachability,
                                "purl": props.get("purl"),
                                "ghsaId": props.get("ghsaId"),
                                "cveId": props.get("cveId"),
                                "source": "socket-facts"
                            }
                        })

        if grouping == "alert":
            for grouped in grouped_results.values():
                states = grouped["properties"].get("reachabilityStates", [])
                if "reachable" in states:
                    grouped["properties"]["reachability"] = "reachable"
                elif states:
                    grouped["properties"]["reachability"] = states[0]
                results_list.append(grouped)

        sarif_data["runs"][0]["tool"]["driver"]["rules"] = list(rules_map.values())
        sarif_data["runs"][0]["results"] = results_list
        return sarif_data

    @staticmethod
    def create_security_comment_json(diff: Diff) -> dict:
        scan_failed = False
        if len(diff.new_alerts) > 0:
            for alert in diff.new_alerts:
                alert: Issue
                if alert.error:
                    scan_failed = True
                    break
        output = {
            "scan_failed": scan_failed,
            "new_alerts": [],
            "full_scan_id": diff.id,
            "diff_url": diff.diff_url
        }
        for alert in diff.new_alerts:
            alert: Issue
            output["new_alerts"].append(json.loads(str(alert)))
        return output

    @staticmethod
    def _pkg_type_to_package_manager(pkg_type: str) -> str:
        """Map Socket pkg_type to GitLab package_manager name for dependency_files."""
        mapping = {
            "npm": "npm",
            "pypi": "pip",
            "go": "go",
            "maven": "maven",
            "gem": "bundler",
            "nuget": "nuget",
            "cargo": "cargo",
        }
        return mapping.get(pkg_type, pkg_type or "unknown")

    @staticmethod
    def map_socket_severity_to_gitlab(severity: str) -> str:
        """
        Map Socket severity levels to GitLab severity levels.

        Socket: critical, high, medium/middle, low
        GitLab: Critical, High, Medium, Low, Info, Unknown
        """
        severity_mapping = {
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "middle": "Medium",  # Socket's older format
            "low": "Low",
        }
        return severity_mapping.get(severity.lower(), "Unknown")

    @staticmethod
    def generate_uuid_from_alert_gitlab(alert: Issue) -> str:
        """
        Generate deterministic UUID for vulnerability based on alert properties.
        This ensures consistent IDs across runs for the same vulnerability.
        """
        # Names alone collide across ecosystems and namespaces. Full scans and
        # comparisons use different PURL prefixes, so normalize those while
        # retaining the namespace and version in the package coordinate.
        ecosystem = getattr(alert, "pkg_type", "") or ""
        purl = getattr(alert, "purl", "") or f"{alert.pkg_name}@{alert.pkg_version}"
        coordinate = purl.removeprefix("pkg:").lstrip("/").removeprefix(f"{ecosystem}/")
        # Every CVE of one severity on a package shares a type, so keep the
        # advisory ID as well. Manifest details do not affect finding identity.
        advisory = alert.advisory_id() if hasattr(alert, "advisory_id") else ""
        unique_str = json.dumps(
            [ecosystem, coordinate, alert.type, alert.severity, advisory],
            separators=(",", ":"),
        )

        # Generate UUID5 (deterministic) from namespace and unique string
        namespace = uuid.UUID('6ba7b810-9dad-11d1-80b4-00c04fd430c8')  # DNS namespace
        return str(uuid.uuid5(namespace, unique_str))

    @staticmethod
    def extract_identifiers_gitlab(alert: Issue) -> list:
        """
        Extract CVE and other identifiers from alert properties.

        Socket stores CVE info in alert.props dict.
        Returns array of identifier objects per GitLab schema.
        """
        identifiers = []

        # Primary identifier: Socket alert type. The GitLab schema types identifier
        # url as a string matching ^(https?|ftp)://, so an absent url is omitted
        # rather than sent as null, which fails validation for the whole finding.
        socket_identifier = {
            "type": "socket_alert",
            "name": f"Socket {alert.type}",
            "value": alert.type,
        }
        alert_url = getattr(alert, "url", None)
        if alert_url:
            socket_identifier["url"] = alert_url
        identifiers.append(socket_identifier)

        props = getattr(alert, "props", None) or {}
        # Alerts reach Issue.props from several sources, so both spellings of each
        # field are in play; core.alert_selection matches on the same pair. "cve" is
        # the older spelling and still appears in some payloads.
        identifier_fields = (
            (("cveId", "cve_id", "cve"), "cve", "https://nvd.nist.gov/vuln/detail/"),
            (("ghsaId", "ghsa_id"), "ghsa", "https://github.com/advisories/"),
        )
        seen = set()
        for fields, identifier_type, url_prefix in identifier_fields:
            for field in fields:
                values = props.get(field)
                if isinstance(values, str):
                    values = [values]
                elif not isinstance(values, (list, tuple)):
                    continue
                for value in values:
                    if not isinstance(value, str) or not value.strip():
                        continue
                    value = value.strip()
                    identifier_key = (identifier_type, value.upper())
                    if identifier_key in seen:
                        continue
                    seen.add(identifier_key)
                    identifiers.append({
                        "type": identifier_type,
                        "name": value,
                        "value": value,
                        "url": f"{url_prefix}{value}"
                    })

        return identifiers

    @staticmethod
    def extract_location_gitlab(alert: Issue) -> dict:
        """
        Extract location information for GitLab report.

        GitLab location requires:
        - file: path to manifest file
        - dependency: package name and version
        """
        manifest_file = ""

        introduced_by = getattr(alert, "introduced_by", None)
        if isinstance(introduced_by, list) and introduced_by:
            first_entry = introduced_by[0]
            if isinstance(first_entry, (list, tuple)) and len(first_entry) >= 2:
                manifest_file = (first_entry[1] or "").split(";")[0]

        if not manifest_file:
            manifest_file = (getattr(alert, "manifests", "") or "").split(";")[0]

        if not manifest_file:
            # A transitive package whose ancestors are not in this scan has no
            # introduced_by chain, but the package still records its own manifest.
            for entry in getattr(alert, "manifest_files", None) or []:
                candidate = entry.get("file") if isinstance(entry, dict) else None
                if candidate:
                    manifest_file = candidate
                    break

        location = {
            "file": manifest_file or "unknown",
            "dependency": {
                "package": {
                    "name": alert.pkg_name
                },
                "version": alert.pkg_version,
                "direct": bool(getattr(alert, "direct", False))
            }
        }

        return location

    @staticmethod
    def create_security_comment_gitlab(diff: Diff) -> dict:
        """
        Create GitLab Dependency Scanning report format from Socket scan results.

        Spec: https://docs.gitlab.com/ee/development/integrations/secure.html
        Schema: https://gitlab.com/gitlab-org/security-products/security-report-schemas

        Args:
            diff: Diff report containing new_alerts and package information

        Returns:
            Dictionary compliant with GitLab Dependency Scanning schema
        """
        from socketsecurity import __version__

        gitlab_report = {
            "version": "15.0.0",  # GitLab schema version
            "scan": {
                "analyzer": {
                    "id": "socket-security",
                    "name": "Socket Security",
                    "version": __version__,
                    "vendor": {
                        "name": "Socket"
                    }
                },
                "scanner": {
                    "id": "socket-cli",
                    "name": "Socket CLI",
                    "version": __version__,
                    "vendor": {
                        "name": "Socket"
                    }
                },
                "type": "dependency_scanning",
                "start_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
                "end_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
                "status": "success"
            },
            "vulnerabilities": [],
            "dependency_files": []
        }

        dep_files_map: dict = {}

        all_alerts = list(diff.new_alerts) + list(getattr(diff, 'unchanged_alerts', []))
        seen_ids = set()
        for alert in all_alerts:
            vulnerability_id = Messages.generate_uuid_from_alert_gitlab(alert)
            # GitLab expects each finding ID once per report.
            if vulnerability_id in seen_ids:
                continue
            seen_ids.add(vulnerability_id)
            vulnerability = {
                "id": vulnerability_id,
                "category": "dependency_scanning",
                "name": alert.title if hasattr(alert, 'title') else f"{alert.type} in {alert.pkg_name}",
                "message": f"{alert.pkg_name}@{alert.pkg_version}: {alert.title if hasattr(alert, 'title') else alert.type}",
                "description": alert.description if hasattr(alert, 'description') and alert.description else "",
                "severity": Messages.map_socket_severity_to_gitlab(alert.severity),
                "identifiers": Messages.extract_identifiers_gitlab(alert),
                "links": [{"url": alert.url}] if hasattr(alert, 'url') and alert.url else [],
                "location": Messages.extract_location_gitlab(alert)
            }

            if hasattr(alert, 'suggestion') and alert.suggestion:
                vulnerability["solution"] = alert.suggestion

            gitlab_report["vulnerabilities"].append(vulnerability)

            file_path = vulnerability["location"]["file"]
            if file_path != "unknown":
                pkg_manager = Messages._pkg_type_to_package_manager(
                    alert.pkg_type if hasattr(alert, 'pkg_type') else ""
                )
                if file_path not in dep_files_map:
                    dep_files_map[file_path] = {
                        "path": file_path,
                        "package_manager": pkg_manager,
                        "dependencies": []
                    }
                dep_files_map[file_path]["dependencies"].append({
                    "package": {"name": alert.pkg_name},
                    "version": alert.pkg_version
                })

        gitlab_report["dependency_files"] = list(dep_files_map.values())

        return gitlab_report

    # A blank line terminates a CommonMark HTML block. When that happens inside
    # the alerts table the closing tags that follow are no longer treated as
    # markup, and because they are indented four or more spaces they render as a
    # literal code block containing `</blockquote></details>` instead.
    MAX_HTML_INDENT = 3

    @staticmethod
    def inline_html_text(value) -> str:
        """
        Collapses API supplied text onto a single line.

        Alert descriptions and suggestions are interpolated into the comment HTML,
        so an embedded newline would otherwise be able to close the surrounding
        HTML block early.

        :param value: The value to flatten. ``None`` becomes an empty string.
        :return: str - The value with all whitespace runs collapsed to a single space.
        """
        if value is None:
            return ""
        return " ".join(str(value).split())

    @staticmethod
    def html_text(value) -> str:
        """Flatten a value onto one line and escape it for an HTML text node.

        Manifest paths and sources come from the customer's repository, so any PR
        author controls them: a directory named ``![x](https://host/p.png)`` or
        carrying a raw tag would otherwise render as that markup inside a comment
        posted by a trusted integration. Alert text comes from the API and is
        escaped for the same reason, since neither is markup the CLI authored.
        """
        return escape(Messages.inline_html_text(value))

    # Enough to name the usual one or two ancestors without letting a package
    # pulled in by dozens of direct dependencies swamp the alert row.
    INTRODUCED_BY_LIMIT = 5

    @staticmethod
    def introduced_by_html(alert: Issue) -> str:
        """Name the direct dependencies that pulled a transitive package in.

        Returns an empty string for a direct dependency, or for a transitive one
        whose ancestors are not in this scan, so the row only gains a line when
        there is an ancestor to name.
        """
        ancestors = []
        for entry in getattr(alert, "introduced_by", None) or []:
            if not isinstance(entry, (list, tuple)) or not entry:
                continue
            source = entry[0]
            if source and source != "direct" and source not in ancestors:
                ancestors.append(source)
        if not ancestors:
            return ""

        shown = ancestors[:Messages.INTRODUCED_BY_LIMIT]
        names = ", ".join(f"<code>{Messages.html_text(name)}</code>" for name in shown)
        hidden = len(ancestors) - len(shown)
        if hidden:
            names += f" and {hidden} more"
        return f"<p><strong>Introduced by:</strong> {names}</p>"

    @staticmethod
    def html_attr(value) -> str:
        """Escape a value for an HTML attribute, quotes included.

        Used for href and src, where an unescaped quote closes the attribute and
        everything after it is read as more attributes.
        """
        return escape(Messages.inline_html_text(value), quote=True)

    @staticmethod
    def comment_marker_text(value) -> str:
        """Neutralize an HTML comment terminator inside a marker value.

        The alert markers carry the package name so the comment can be rewritten
        later, and the parser reads them back verbatim -- so this cannot escape the
        value, only stop it ending the comment early.
        """
        return str(value or "").replace("-->", "--&gt;").replace("<!--", "&lt;!--")

    @staticmethod
    def normalize_comment_html(comment: str) -> str:
        """
        Makes generated comment markup safe for the CommonMark renderers used by
        GitHub and GitLab.

        Drops whitespace-only lines (an optional section that rendered as empty
        leaves one behind) and caps indentation below the four spaces that would
        start an indented code block. Intentional separators - lines that are
        genuinely empty - are preserved so markdown blocks still break apart.

        :param comment: str - The generated comment body.
        :return: str - The comment body with unrenderable whitespace removed.
        """
        lines = []
        for line in comment.split("\n"):
            if line and not line.strip():
                continue
            stripped = line.lstrip()
            indent = min(len(line) - len(stripped), Messages.MAX_HTML_INDENT)
            lines.append(" " * indent + stripped)
        return "\n".join(lines)

    @staticmethod
    def security_comment_no_alerts_template(view_report_url: str = "") -> str:
        """
        Generates the body used when there is nothing left to report.

        Alerts raised on an early commit are frequently resolved later in the same
        pull request. Rewriting the comment to this body keeps the Socket comment
        in place - so a later commit that reintroduces an alert updates it rather
        than posting a second comment - without leaving the "Caution" banner above
        an empty alerts table.

        :param view_report_url: str - Optional link to the full Socket report.
        :return: str - The formatted Markdown/HTML string.
        """
        lines = [
            "<!-- socket-security-comment-actions -->",
            "",
            "> **✅ Socket Security**  ",
            "> No dependency alerts to report. Any alerts previously reported on this "
            "pull request have been resolved or ignored.",
        ]
        if view_report_url:
            lines += ["", f"[View full report]({view_report_url})"]
        return "\n".join(lines) + "\n"

    @staticmethod
    def get_view_report_url(diff: Diff) -> str:
        """
        Resolves the report link for a diff, preferring the PR/MR diff view.

        :param diff: Diff - Diff report to pull the URL from.
        :return: str - The report URL, or an empty string when neither is set.
        """
        if getattr(diff, "diff_url", None):
            return diff.diff_url
        if getattr(diff, "report_url", None):
            return diff.report_url
        return ""

    QUALIFIED_ALERT_MARKER_PREFIX = "package:"
    # Rows an ignore comment can't remove. These markers leave out the package
    # coordinate on purpose: a named ignore matches a row by its "<package>@<version>"
    # marker, so it can't match these.
    KEPT_ERROR_ALERT_MARKER = "kept-error"
    LOWERED_WARN_ALERT_MARKER = "lowered-warn"
    KEPT_WARN_ALERT_MARKER = "kept-warn"
    KEPT_ALERT_MARKERS = (KEPT_ERROR_ALERT_MARKER, LOWERED_WARN_ALERT_MARKER, KEPT_WARN_ALERT_MARKER)

    @staticmethod
    def kept_alert_marker(alerts: list) -> Optional[str]:
        """The marker for a row an ignore comment can't remove, or None when it removes it."""
        kept = {alert.kept_action_after_pull_request_ignore() for alert in alerts}
        if not kept - {None}:
            return None
        if not any(alert.error for alert in alerts):
            return Messages.KEPT_WARN_ALERT_MARKER
        if "error" in kept:
            return Messages.KEPT_ERROR_ALERT_MARKER
        return Messages.LOWERED_WARN_ALERT_MARKER

    @staticmethod
    def alert_package_marker(alert: Issue, coordinate: str) -> str:
        if coordinate != f"{alert.pkg_name}@{alert.pkg_version}":
            coordinate = f"{Messages.QUALIFIED_ALERT_MARKER_PREFIX}{alert.pkg_type}/{coordinate}"
        return Messages.comment_marker_text(coordinate)

    @staticmethod
    def license_group_row(alerts: list, diff: Diff, config, show_ignore: bool) -> str:
        """One row of the security comment table for a package's license policy violations."""
        row = ""
        action = "Block" if any(alert.error for alert in alerts) else "Warn"
        first_alert = alerts[0]
        
        # Use orange diamond for license policy violations
        license_icon = "🔶"
        
        package = f"{first_alert.package_name_with_namespace()}@{first_alert.pkg_version}"
        license_label = Messages.html_text(package)
        kept_marker = Messages.kept_alert_marker(alerts)
        license_marker = kept_marker or Messages.alert_package_marker(first_alert, package)
        show_ignore = show_ignore and kept_marker not in (
            Messages.KEPT_ERROR_ALERT_MARKER, Messages.KEPT_WARN_ALERT_MARKER,
        )

        # Build license findings list
        license_findings = []
        for alert in alerts:
            license_findings.append(alert.title)
        
        row += f"""
<!-- start-socket-alert-{license_marker} -->
<tr>
  <td><strong>{action}</strong></td>
  <td align="center">{license_icon}</td>
  <td>
    <details>
      <summary>{license_label} has a License Policy Violation.</summary>
      <p><strong>License findings:</strong></p>
      <ul>
"""
        for finding in license_findings:
            row += f"        <li>{Messages.html_text(finding)}</li>\n"
        
        
        # Generate proper manifest URL for license violations
        license_manifest_url = Messages.get_manifest_file_url(diff, first_alert.manifests, config)

        license_ignore_html = (
            f"<p><em>Mark the package as acceptable risk:</em> To ignore findings for this package version in this pull request, reply with "
            f"<code>@SocketSecurity ignore {Messages.html_text(first_alert.pkg_type)}/{license_label}</code>. "
            f"You can also ignore all packages with <code>@SocketSecurity ignore-all</code>. "
            f"To ignore an alert for all future pull requests, use Socket's Dashboard to change the triage state of this alert.</p>"
        ) if show_ignore else ""
        row += f"""      </ul>
      <p><strong>From:</strong> <a href="{Messages.html_attr(license_manifest_url)}">Manifest File</a></p>
      {Messages.introduced_by_html(first_alert)}
      <p>ℹ️ Read more on: <a href="{Messages.html_attr(first_alert.url)}">This package</a> | <a href="https://socket.dev/alerts/license">What is a license policy violation?</a></p>
      <blockquote>
        <p><em>Next steps:</em> Take a moment to review the security alert above. Review the linked package source code to understand the potential risk. Ensure the package is not malicious before proceeding. If you're unsure how to proceed, reach out to your security team or ask the Socket team for help at <strong>support@socket.dev</strong>.</p>
        <p><em>Suggestion:</em> Find a package that does not violate your license policy or adjust your policy to allow this package's license.</p>
        {license_ignore_html}
      </blockquote>
    </details>
  </td>
</tr>
<!-- end-socket-alert-{license_marker} -->
    """
        return row

    @staticmethod
    def security_alert_row(alert: Issue, diff: Diff, config, show_ignore: bool) -> str:
        """One row of the security comment table for a non-license alert."""
        severity_icon = Messages.get_severity_icon(alert.severity)
        action = "Block" if alert.error else "Warn"
        details_open = ""
        patched_version = Messages.get_patched_version(alert)
        patched_version_html = (
            "<p><strong>Patched version:</strong> "
            f"<code>{Messages.html_text(patched_version)}</code></p>"
            if patched_version else ""
        )
        # Generate proper manifest URL
        manifest_url = Messages.get_manifest_file_url(diff, alert.manifests, config)
        package = f"{alert.package_name_with_namespace()}@{alert.pkg_version}"
        pkg_label = Messages.html_text(package)
        kept_marker = Messages.kept_alert_marker([alert])
        pkg_marker = kept_marker or Messages.alert_package_marker(alert, package)
        show_ignore = show_ignore and kept_marker not in (
            Messages.KEPT_ERROR_ALERT_MARKER, Messages.KEPT_WARN_ALERT_MARKER,
        )
        ignore_html = (
            f"<p><em>Mark as acceptable risk:</em> To ignore this alert only in this pull request, reply with:<br/>"
            f"<code>@SocketSecurity ignore {Messages.html_text(alert.pkg_type)}/{pkg_label}</code><br/>"
            f"Or ignore all future alerts with:<br/>"
            f"<code>@SocketSecurity ignore-all</code></p>"
        ) if show_ignore else ""
        return f"""
<!-- start-socket-alert-{pkg_marker} -->
<tr>
  <td><strong>{action}</strong></td>
  <td align="center">
      <img src="{severity_icon}" alt="{Messages.html_attr(alert.severity)}" width="20" height="20">
  </td>
  <td>
    <details {details_open}>
      <summary>{pkg_label} - {Messages.alert_title_html(alert)}</summary>
      <p><strong>Note:</strong> {Messages.html_text(alert.description)}</p>
      {patched_version_html}
      <p><strong>Source:</strong> <a href="{Messages.html_attr(manifest_url)}">Manifest File</a></p>
      {Messages.introduced_by_html(alert)}
      <p>ℹ️ Read more on:
      <a href="{Messages.html_attr(alert.url)}">This package</a> |
      <a href="https://socket.dev/alerts/malware">What is known malware?</a></p>
      <blockquote>
        <p><em>Suggestion:</em> {Messages.html_text(alert.suggestion)}</p>
        {ignore_html}
      </blockquote>
    </details>
  </td>
</tr>
<!-- end-socket-alert-{pkg_marker} -->
    """

    @staticmethod
    def _advisory_id_pattern(ids) -> "re.Pattern[str]":
        """Matches any of the IDs in full, so CVE-2021-2333 does not match inside CVE-2021-23337."""
        alternatives = "|".join(re.escape(advisory) for advisory in sorted(ids, key=len, reverse=True))
        return re.compile(rf"(?<![\w-])(?:{alternatives})(?![\w-])", re.IGNORECASE)

    @staticmethod
    def advisory_ids_for_title(alert: Issue) -> list:
        """The alert's GHSA and CVE IDs, GHSA first, minus any its title already names."""
        title = getattr(alert, "title", "") or ""
        ids = alert.advisory_ids() if hasattr(alert, "advisory_ids") else []
        return [
            advisory for advisory in ids
            if not Messages._advisory_id_pattern([advisory]).search(title)
        ]

    @staticmethod
    def alert_title_with_advisory(alert: Issue) -> str:
        """The alert title, followed by its GHSA and CVE IDs when it has them.

        Every CVE of one severity shares a title ("Critical CVE"), so without the
        ID two advisories on the same package render as identical rows.
        """
        title = getattr(alert, "title", "") or ""
        ids = Messages.advisory_ids_for_title(alert)
        if ids:
            return f"{title} ({', '.join(ids)})"
        return title

    @staticmethod
    def _advisory_link_base(advisory: str) -> str | None:
        for pattern, base_url in ADVISORY_LINK_BASES:
            if pattern.match(advisory):
                return base_url
        return None

    @staticmethod
    def advisory_link_html(advisory: str, label_html: str | None = None) -> str:
        """An advisory ID linked to its public advisory page.

        Only IDs in the canonical GHSA or CVE shape are linked, so an unexpected
        value renders as escaped text instead of an arbitrary URL path.
        """
        label = Messages.html_text(advisory) if label_html is None else label_html
        base_url = Messages._advisory_link_base(advisory)
        if base_url is None:
            return label
        return f'<a href="{Messages.html_attr(base_url + advisory)}">{label}</a>'

    @staticmethod
    def alert_title_html(alert: Issue) -> str:
        """The PR/MR comment row title as HTML.

        The title is escaped. The alert's GHSA and CVE IDs are linked in place where
        the title names them in full, and the remaining IDs follow once, linked, in
        parentheses. Only canonical GHSA and CVE IDs become links.
        """
        title_html = Messages.html_text(getattr(alert, "title", "") or "")
        ids = alert.advisory_ids() if hasattr(alert, "advisory_ids") else []
        remaining = Messages.advisory_ids_for_title(alert)
        # Canonical IDs are letters, digits and hyphens, which escaping leaves alone.
        in_title = {
            advisory.upper(): advisory
            for advisory in ids
            if advisory not in remaining and Messages._advisory_link_base(advisory)
        }
        if in_title:
            title_html = Messages._advisory_id_pattern(in_title.values()).sub(
                lambda match: Messages.advisory_link_html(
                    in_title[match.group(0).upper()], match.group(0)
                ),
                title_html,
            )
        if not remaining:
            return title_html
        links = ", ".join(Messages.advisory_link_html(advisory) for advisory in remaining)
        return f"{title_html} ({links})"

    @staticmethod
    def security_comment_template(diff: Diff, config=None) -> str:
        """Render the PR/MR security comment within the provider's size limit."""
        view_report_url = Messages.get_view_report_url(diff)
        new_alerts = diff.new_alerts
        existing_alerts = Messages.existing_comment_alerts(diff, config)
        if not new_alerts and not existing_alerts:
            return Messages.security_comment_no_alerts_template(view_report_url)

        comment = """<!-- socket-security-comment-actions -->

> **❗️ Caution**  
> **Review the following alerts detected in dependencies.**  
>  
> According to your organization's policies, you **must** resolve all **"Block"** alerts before proceeding. It's recommended to resolve **"Warn"** alerts too.  
> Learn more about [Socket](https://socket.dev).

<!-- start-socket-updated-alerts-table -->
"""
        table_open = """<table>
  <thead>
    <tr>
      <th>Action</th>
      <th>Severity</th>
      <th align="left">Alert (click for details)</th>
    </tr>
  </thead>
  <tbody>"""
        table_close = """
  </tbody>
</table>
"""
        new_header = comment + table_open
        new_footer = table_close + "<!-- end-socket-alerts-table -->\n"
        if not new_alerts:
            new_header += """
<tr>
  <td colspan="3">No new alerts in this change.</td>
</tr>
"""
        existing_header = existing_footer = ""
        if existing_alerts:
            existing_header = f"""
<!-- start-socket-existing-alerts -->
**Existing alerts ({len(existing_alerts)}).** The baseline also contains these findings. {Messages.existing_alerts_effect(existing_alerts, config)}

{table_open}"""
            existing_footer = table_close + "<!-- end-socket-existing-alerts -->\n"

        new_groups = Messages.comment_alert_groups(new_alerts)
        new_groups.sort(key=lambda group: group[0].type == "licenseSpdxDisj")
        existing_groups = Messages.comment_alert_groups(existing_alerts)
        existing_groups.sort(key=lambda group: not any(alert.error for alert in group))

        # Reserve the full table structure and the largest possible omission notices
        # before adding rows, so a large new section cannot displace the footer.
        reserved = (
            new_header, new_footer, existing_header, existing_footer,
            Messages.omitted_comment_alerts("new", len(new_alerts), new_groups),
            Messages.omitted_comment_alerts("existing", len(existing_alerts), existing_groups),
        )
        budget = Messages.SECURITY_COMMENT_SIZE_BUDGET - sum(len(part.encode()) for part in reserved)
        report_link = f"\n[View full report]({view_report_url}?action=error%2Cwarn)\n" if view_report_url else ""
        report_link_size = len(report_link.encode())
        if report_link_size > budget:
            report_link = ""
            report_link_size = 0
        budget -= report_link_size

        new_rows, new_count, new_omitted = Messages.comment_alert_rows(new_groups, diff, config, budget)
        existing_rows, existing_count, existing_omitted = Messages.comment_alert_rows(
            existing_groups, diff, config, budget - len(new_rows.encode())
        )
        return Messages.normalize_comment_html(
            new_header + new_rows + new_footer
            + Messages.omitted_comment_alerts("new", len(new_alerts) - new_count, new_omitted)
            + existing_header + existing_rows + existing_footer
            + Messages.omitted_comment_alerts("existing", len(existing_alerts) - existing_count, existing_omitted)
            + report_link
        )

    # Use UTF-8 bytes so multibyte text counts toward the comment size budget.
    SECURITY_COMMENT_SIZE_BUDGET = 60000
    NEW_ALERTS_TRUNCATED_MARKER = "<!-- socket-new-alerts-truncated -->"
    EXISTING_ALERTS_TRUNCATED_MARKER = "<!-- socket-existing-alerts-truncated -->"
    KEPT_ERROR_ALERTS_TRUNCATED_MARKER = "<!-- socket-kept-error-alerts-truncated -->"
    LOWERED_WARN_ALERTS_TRUNCATED_MARKER = "<!-- socket-lowered-warn-alerts-truncated -->"
    KEPT_WARN_ALERTS_TRUNCATED_MARKER = "<!-- socket-kept-warn-alerts-truncated -->"

    @staticmethod
    def omitted_comment_alerts(section: str, count: int, omitted_groups: list = ()) -> str:
        if not count:
            return ""
        marker = (
            Messages.NEW_ALERTS_TRUNCATED_MARKER if section == "new"
            else Messages.EXISTING_ALERTS_TRUNCATED_MARKER
        )
        kept_markers = {Messages.kept_alert_marker(group) for group in omitted_groups}
        truncated_kept = "".join(
            f"{truncated}\n"
            for kept, truncated in (
                (Messages.KEPT_ERROR_ALERT_MARKER, Messages.KEPT_ERROR_ALERTS_TRUNCATED_MARKER),
                (Messages.LOWERED_WARN_ALERT_MARKER, Messages.LOWERED_WARN_ALERTS_TRUNCATED_MARKER),
                (Messages.KEPT_WARN_ALERT_MARKER, Messages.KEPT_WARN_ALERTS_TRUNCATED_MARKER),
            )
            if kept in kept_markers
        )
        return (
            f"\n{marker}\n{truncated_kept}\n{count} more {section} alert(s) are not shown here "
            "to keep this comment within GitHub's size limit.\n"
        )

    @staticmethod
    def existing_alerts_effect(existing_alerts: list, config) -> str:
        """Say whether the existing alerts fail this run.

        Under ``--disable-blocking`` they are listed but don't change the exit code,
        so the comment must not claim they fail the run.
        """
        blocking = sum(1 for alert in existing_alerts if alert.error)
        if not blocking:
            return "None has a **Block** action, so they don't fail the run."
        if getattr(config, "disable_blocking", False):
            verb = "has" if blocking == 1 else "have"
            return (
                f"{blocking} {verb} a **Block** action but don't fail the run, "
                "because `--disable-blocking` is set."
            )
        return f"`--strict-blocking` fails the run on the {blocking} with a **Block** action."

    @staticmethod
    def existing_comment_alerts(diff: Diff, config) -> list:
        """Existing alerts to show in the PR comment.

        Only under --strict-blocking, where they fail the run: without it they
        don't affect the result, and listing them would bury the new ones.
        """
        if not (config and getattr(config, "strict_blocking", False)):
            return []
        new_keys = {alert.consolidation_key() for alert in getattr(diff, "new_alerts", []) or []}
        return [
            alert for alert in getattr(diff, "unchanged_alerts", []) or []
            if (alert.error or alert.warn) and alert.consolidation_key() not in new_keys
        ]

    @staticmethod
    def comment_alert_groups(alerts: list) -> list:
        """Group license findings by package, keeping each security alert in its own row."""
        entries = []
        license_groups: dict = {}
        for alert in alerts:
            if alert.type == "licenseSpdxDisj":
                coordinate = getattr(alert, "purl", "") or f"{alert.pkg_name}@{alert.pkg_version}"
                purl_key = (alert.pkg_type, coordinate)
                if purl_key not in license_groups:
                    license_groups[purl_key] = []
                    entries.append(license_groups[purl_key])
                license_groups[purl_key].append(alert)
            else:
                entries.append([alert])
        return entries

    @staticmethod
    def comment_alert_rows(groups: list, diff: Diff, config, budget: int) -> tuple[str, int, list]:
        """Keep the row order when the size budget cuts a table short; also return the groups cut."""
        show_ignore = not (config and getattr(config, "disable_ignore", False))
        rows = []
        shown = 0
        for index, group in enumerate(groups):
            if budget <= 0:
                return "".join(rows), shown, groups[index:]
            if group[0].type == "licenseSpdxDisj":
                row = Messages.license_group_row(group, diff, config, show_ignore)
            else:
                row = Messages.security_alert_row(group[0], diff, config, show_ignore)
            row_size = len(row.encode())
            if row_size > budget:
                return "".join(rows), shown, groups[index:]
            rows.append(row)
            budget -= row_size
            shown += len(group)
        return "".join(rows), shown, []

    @staticmethod
    def get_severity_icon(severity: str) -> str:
        """
        Maps severity levels to their corresponding badge/icon URLs.

        :param severity: str - Severity level (e.g., "Critical", "High").
        :return: str - Badge/icon URL.
        """
        severity_map = {
            "critical": "https://github-app-statics.socket.dev/severity-3.svg",
            "high": "https://github-app-statics.socket.dev/severity-2.svg",
            "medium": "https://github-app-statics.socket.dev/severity-1.svg",
            "low": "https://github-app-statics.socket.dev/severity-0.svg",
        }
        return severity_map.get(severity.lower(), "https://github-app-statics.socket.dev/severity-0.svg")


    @staticmethod
    def create_next_steps(md: MdUtils, next_steps: dict):
        """
        Creates the next steps section of the security comment template
        :param md: MdUtils - Main markdown variable
        :param next_steps: Dict - Contains the detected next steps to include
        :return:
        """
        for step in next_steps:
            detail = next_steps[step]
            md.new_line("<details>")
            md.new_line(f"<summary>{step}</summary>")
            for line in detail:
                md.new_paragraph(line)
            md.new_line("</details>")
        return md

    @staticmethod
    def create_deeper_look(md: MdUtils) -> MdUtils:
        """
        Creates the deeper look section for the Security Comment Template
        :param md: MdUtils - Main markdown variable
        :return:
        """
        md.new_line("<details>")
        md.new_line("<summary>Take a deeper look at the dependency</summary>")
        md.new_paragraph(
            "Take a moment to review the security alert above. Review the linked package source code to understand the "
            "potential risk. Ensure the package is not malicious before proceeding. If you're unsure how to proceed, "
            "reach out to your security team or ask the Socket team for help at support [AT] socket [DOT] dev."
        )
        md.new_line("</details>")
        return md

    @staticmethod
    def create_remove_package(md: MdUtils) -> MdUtils:
        """
        Creates the remove packages suggestion section for the Security Comment Template
        :param md:
        :return:
        """
        md.new_line("<details>")
        md.new_line("<summary>Remove the package</summary>")
        md.new_paragraph(
            "If you happen to install a dependency that Socket reports as "
            "[https://socket.dev/npm/issue/malware](Known Malware) you should immediately remove it and select a "
            "different dependency. For other alert types, you may may wish to investigate alternative packages or "
            "consider if there are other ways to mitigate the specific risk posed by the dependency."
        )
        md.new_line("</details>")
        return md

    @staticmethod
    def create_acceptable_risk(md: MdUtils, ignore_commands: list) -> MdUtils:
        """
        Creates the comment on how to accept risk for the Security Comment Template
        :param md: MdUtils - Main markdown variable
        :param ignore_commands: List of detected ignore commands based on the alerts associated purls
        :return:
        """
        md.new_line("<details>")
        md.new_line("<summary>Mark a package as acceptable risk</summary>")
        md.new_paragraph(
            "To ignore an alert, reply with a comment starting with `SocketSecurity ignore` followed by a space "
            "separated list of `ecosystem/package-name@version` specifiers. e.g. `SocketSecurity ignore npm/foo@1.0.0`"
            " or ignore all packages with `SocketSecurity ignore-all`"
        )
        md.new_list(ignore_commands)
        md.new_line("</details>")
        return md

    @staticmethod
    def create_security_alert_table(diff: Diff, md: MdUtils) -> tuple[MdUtils, list, dict]:
        """
        Creates the detected issues table based on alert actions from the API
        :param diff: Diff - Diff report with the detected issues
        :param md: MdUtils - Main markdown variable
        :return:
        """
        alert_table = [
            "Alert",
            "Package",
            "Introduced by",
            "Manifest File",
            "CI"
        ]
        num_of_alert_columns = len(alert_table)
        next_steps = {}
        ignore_commands = []
        for alert in diff.new_alerts:
            alert: Issue
            if alert.next_step_title not in next_steps:
                next_steps[alert.next_step_title] = [
                    alert.description,
                    alert.suggestion
                ]
            ignore = f"`SocketSecurity ignore {alert.purl}`"
            if ignore not in ignore_commands:
                ignore_commands.append(ignore)
            manifest_str, source_str = Messages.create_sources(alert)
            purl_url = f"[{alert.purl}]({alert.url})"
            if alert.error:
                emoji = ':no_entry_sign:'
            else:
                emoji = ':warning:'
            row = [
                alert.title,
                purl_url,
                source_str,
                manifest_str,
                emoji
            ]
            if row not in alert_table:
                alert_table.extend(row)
        num_of_alert_rows = len(diff.new_alerts) + 1
        md.new_table(
            columns=num_of_alert_columns,
            rows=num_of_alert_rows,
            text=alert_table,
            text_align="left"
        )
        return md, ignore_commands, next_steps

    @staticmethod
    def dependency_overview_template(diff: Diff) -> str:
        """
        Creates the dependency Overview comment and returns a dict of the results
        :param diff: Diff - Diff report with the added & removed packages
        :return:
        """
        md = MdUtils(file_name="markdown_overview_temp.md")
        md.new_line("<!-- socket-overview-comment-actions -->")
        md.new_header(level=1, title="Socket Security: Dependency Overview")
        md.new_line("Review the following changes in direct dependencies. Learn more about [socket.dev](https://socket.dev)")
        md.new_line()
        md = Messages.create_added_table(diff, md)
        md.create_md_file()
        if len(md.file_data_text.lstrip()) >= 65500:
            md = Messages.short_dependency_overview_comment(diff)
        return md.file_data_text.lstrip()

    @staticmethod
    def short_dependency_overview_comment(diff: Diff) -> MdUtils:
        md = MdUtils(file_name="markdown_overview_temp.md")
        md.new_line("<!-- socket-overview-comment-actions -->")
        md.new_header(level=1, title="Socket Security: Dependency Overview")
        md.new_line("Review the following changes in direct dependencies. Learn more about [socket.dev](https://socket.dev)")
        md.new_line()
        md.new_line("The amount of dependency changes were to long for this comment. Please check out the full report")
        md.new_line(f"To view more information about this report checkout the [Full Report]({diff.diff_url})")
        return md

    @staticmethod
    def create_remove_line(diff: Diff, md: MdUtils) -> MdUtils:
        """
        Creates the removed packages line for the Dependency Overview template
        :param diff: Diff - Diff report with the removed packages
        :param md: MdUtils - Main markdown variable
        :return:
        """
        removed_line = "Removed packages:"
        for removed in diff.removed_packages:
            removed: Purl
            package_url = Messages.create_purl_link(removed)
            removed_line += f" {package_url},"
        removed_line = removed_line.rstrip(",")
        md.new_line(removed_line)
        return md

    # Change types the shared badge host publishes an image for. Removed and
    # replaced have no artwork, so they fall back to a bold text label rather than
    # rendering a broken image; added and updated render the available badges.
    DIFF_BADGES = {
        "Added": "diff-added.svg",
        "Updated": "diff-updated.svg",
    }

    @staticmethod
    def get_diff_badge(change: str, package_url: str) -> str:
        """Return the Dependency Overview cell marking how a package changed."""
        badge = Messages.DIFF_BADGES.get(change)
        if not badge:
            return f"**{change}**"
        return f"[![{change}](https://github-app-statics.socket.dev/{badge})]({package_url})"

    @staticmethod
    def create_added_table(diff: Diff, md: MdUtils) -> MdUtils:
        """
        Create the Added packages table for the Dependency Overview template
        :param diff: Diff - Diff report with the Added package information
        :param md: MdUtils - Main markdown variable
        :return:
        """
        # Table column headers
        overview_table = [
            "Diff",
            "Package",
            "Supply Chain<br/>Security",
            "Vulnerability",
            "Quality",
            "Maintenance",
            "License"
        ]
        num_of_overview_columns = len(overview_table)

        count = 0
        changes = (
            ("Added", diff.new_packages),
            ("Updated", diff.updated_packages),
            ("Removed", diff.removed_packages),
            ("Replaced", diff.replaced_packages),
        )
        for change, packages in changes:
            for package in packages:
                package: Purl

                package_url = f"[{package.purl}]({package.url})"
                diff_badge = Messages.get_diff_badge(change, package.url)

                # Scores dynamically converted to badge URLs and linked
                def score_to_badge(score):
                    score_percent = int(score * 100)  # Convert to integer percentage
                    return f"[![{score_percent}](https://github-app-statics.socket.dev/score-{score_percent}.svg)]({package.url})"

                def get_score_for_badge(score_name: str) -> float:
                    scores = getattr(package, "scores", None)
                    if isinstance(scores, dict):
                        raw_score = scores.get(score_name)
                    else:
                        raw_score = getattr(scores, score_name, None) if scores is not None else None

                    if raw_score is None:
                        return 1.0

                    score = float(raw_score)
                    if score > 1:
                        score = score / 100
                    return max(0.0, min(score, 1.0))

                # Generate badges for each score type
                supply_chain_risk_badge = score_to_badge(get_score_for_badge("supplyChain"))
                vulnerability_badge = score_to_badge(get_score_for_badge("vulnerability"))
                quality_badge = score_to_badge(get_score_for_badge("quality"))
                maintenance_badge = score_to_badge(get_score_for_badge("maintenance"))
                license_badge = score_to_badge(get_score_for_badge("license"))

                # Add the row for this package
                row = [
                    diff_badge,
                    package_url,
                    supply_chain_risk_badge,
                    vulnerability_badge,
                    quality_badge,
                    maintenance_badge,
                    license_badge
                ]
                overview_table.extend(row)
                count += 1

        # Calculate total rows for table
        num_of_overview_rows = count + 1  # Include header row

        # Generate Markdown table
        md.new_table(
            columns=num_of_overview_columns,
            rows=num_of_overview_rows,
            text=overview_table,
            text_align="center"
        )
        return md

    @staticmethod
    def create_purl_link(details: Purl) -> str:
        """
        Creates the Purl link for the Dependency Overview Comment for the added packages
        :param details: Purl - Details about the package needed to create the URLs
        :return:
        """
        package_url = f"[{details.purl}]({details.url})"
        return package_url

    @staticmethod
    def create_console_security_alert_table(diff: Diff) -> PrettyTable:
        """
        Creates the detected issues table based on alert actions from the API
        :param diff: Diff - Diff report with the detected issues
        :return:
        """
        alert_table = PrettyTable(
            [
                "Alert",
                "Package",
                "Patched Version",
                "url",
                "Introduced by",
                "Manifest File",
                "CI Status"
            ]
        )
        for alert in diff.new_alerts:
            alert: Issue
            manifest_str, source_str = Messages.create_sources(alert, "console")
            if alert.error:
                state = "block"
            elif alert.warn:
                state = "warn"
            elif alert.monitor:
                state = "monitor"
            else:
                state = "ignore"
            row = [
                alert.title,
                alert.purl,
                Messages.get_patched_version(alert),
                alert.url,
                source_str,
                manifest_str,
                state
            ]
            alert_table.add_row(row)
        return alert_table

    @staticmethod
    def create_sources(alert: Issue, style="md") -> tuple[str, str]:
        sources = []
        manifests = []

        for source, manifest in alert.introduced_by:
            if style == "md":
                # These land in rendered Markdown, where an unescaped path is read
                # as markup. plain and raw are consumed by Slack, Jira and the
                # console, which do not render HTML, so they stay verbatim.
                add_str = f"<li>{Messages.html_text(manifest)}</li>"
                source_str = f"<li>{Messages.html_text(source)}</li>"
            elif style == "plain":
                add_str = f"• {manifest}"
                source_str = f"• {source}"
            else:  # raw
                add_str = f"{manifest};"
                source_str = f"{source};"

            if source_str not in sources:
                sources.append(source_str)
            if add_str not in manifests:
                manifests.append(add_str)

        if style == "md":
            manifest_str = f"<ul>{''.join(manifests)}</ul>"
            sources_str = f"<ul>{''.join(sources)}</ul>"
        elif style == "plain":
            manifest_str = "\n".join(manifests)
            sources_str = "\n".join(sources)
        else:
            manifest_str = "".join(manifests).rstrip(";")
            sources_str = "".join(sources).rstrip(";")

        return manifest_str, sources_str
