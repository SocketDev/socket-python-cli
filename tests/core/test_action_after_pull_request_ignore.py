"""An ignore comment leaves what the organization's policy keeps.

The API's ``actionAfterPullRequestIgnore`` says what an alert keeps when a pull or
merge request comment ignores its package. These tests serve raw API JSON from a
local HTTP server to the real SDK, so the alerts go through the SDK's parsing and
the full-scan stream's dedupe before the CLI reads them.
"""

import functools
import json
import sys
import threading
from contextlib import nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
from requests.adapters import HTTPAdapter
from socketdev import socketdev
from socketdev.fullscans import FullScanParams

from socketsecurity import socketcli
from socketsecurity.config import CliConfig
from socketsecurity.core import Core
from socketsecurity.core.classes import Comment, Diff, Issue
from socketsecurity.core.messages import Messages
from socketsecurity.core.scm.github import Github
from socketsecurity.core.scm.gitlab import Gitlab
from socketsecurity.core.scm_comments import Comments
from socketsecurity.core.socket_config import SocketConfig

ORG = "acme"
BUCKETS = ("added", "removed", "unchanged", "replaced", "updated")
GOLDEN_DIR = Path(__file__).parent.parent / "data" / "comments"


@pytest.fixture(autouse=True)
def only_localhost(monkeypatch):
    """Fail the test if anything sends a request off this machine, even when the CLI swallows the error."""
    attempts = []
    send = HTTPAdapter.send

    def guarded(self, request, *args, **kwargs):
        host = urlsplit(request.url).hostname
        if host not in ("127.0.0.1", "localhost"):
            attempts.append(request.url)
            raise ConnectionRefusedError(f"test tried to reach {host}")
        return send(self, request, *args, **kwargs)

    monkeypatch.setattr(HTTPAdapter, "send", guarded)
    yield
    assert attempts == []


class SocketApiStub:
    def __init__(self):
        self.routes = {}
        self.requests = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _serve(self):
                path = urlsplit(self.path).path.removeprefix("/v0/")
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                stub.requests.append((self.command, path))
                status, body, content_type = stub.routes.get(
                    (self.command, path), (404, b'{"error": {"message": "not found"}}', "application/json")
                )
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _serve
            do_POST = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}/v0"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def json(self, method, path, payload, status=200):
        self.routes[(method, path)] = (status, json.dumps(payload).encode(), "application/json")

    def ndjson(self, path, *records):
        body = "\n".join(json.dumps(record) for record in records).encode()
        self.routes[("GET", path)] = (200, body, "application/x-ndjson")

    def sdk(self):
        sdk = socketdev(token="synthetic-token", timeout=5)
        sdk.api.api_url = self.base_url
        return sdk


@pytest.fixture
def socket_api():
    stub = SocketApiStub()
    stub.thread.start()
    stub.json("GET", "organizations", {"organizations": {"org-id": {"id": "org-id", "slug": ORG}}})
    stub.json("POST", f"orgs/{ORG}/diff-scans/from-ids", {"diff_scan": {"id": "diff-1"}})
    stub.json("GET", "report/supported", {"npm": {"packagejson": {"pattern": "package.json"}}})
    yield stub
    stub.server.shutdown()
    stub.server.server_close()


def _alert(key, alert_type="malware", action="error", after_ignore=None):
    alert = {
        "key": key,
        "type": alert_type,
        "severity": "critical",
        "category": "supplyChainRisk",
        "props": {},
        "action": action,
    }
    if after_ignore is not None:
        alert["actionAfterPullRequestIgnore"] = after_ignore
    return alert


def _artifact(diff_type, artifact_id, name, alerts=(), version="1.0.0"):
    ref = {
        "direct": True,
        "manifestFiles": [{"file": "package.json", "start": 0, "end": 0}],
        "topLevelAncestors": [],
    }
    removed = diff_type in ("removed", "replaced")
    return {
        "diffType": diff_type,
        "type": "npm",
        "name": name,
        "version": version,
        "id": artifact_id,
        "head": [] if removed else [ref],
        "base": [ref] if removed else [],
        "license": "MIT",
        "licenseDetails": [],
        "author": [],
        "size": 1,
        "score": {},
        "alerts": list(alerts),
    }


def _serve_diff_scan(socket_api, **buckets):
    artifacts = {name: buckets.get(name, []) for name in BUCKETS}
    socket_api.json("GET", f"orgs/{ORG}/diff-scans/diff-1", {"diff_scan": {"id": "diff-1", "artifacts": artifacts}})


def _scan_artifact(artifact_id, name, release, alerts, version="1.0.0"):
    return {
        "id": artifact_id,
        "type": "npm",
        "name": name,
        "version": version,
        "release": release,
        "inputPurl": f"pkg:npm/{name}@{version}",
        "direct": True,
        "manifestFiles": [{"file": "package.json"}],
        "alerts": list(alerts),
    }


def _core(socket_api, *args):
    core = Core(
        config=SocketConfig(api_key="synthetic-token"),
        sdk=socket_api.sdk(),
        cli_config=CliConfig.from_args(["--api-token", "test", *args]),
    )
    core.resolve_base_full_scan_id = Mock(return_value="head")
    core.create_full_scan = Mock(
        return_value=SimpleNamespace(id="new", html_report_url="https://socket.dev/dashboard/org/acme/sbom/new")
    )
    return core


def _diff(core):
    params = FullScanParams(repo="repo", branch="feature")
    params.include_license_details = True
    return core.create_new_diff(["/repo"], params, explicit_files=["/repo/package.json"])


def _comment(body, comment_id=1):
    return Comment(
        id=comment_id,
        body=body,
        body_list=body.split("\n"),
        reactions={"+1": 0},
        user={"login": "maintainer", "id": 7},
    )


def _ignore(*bodies):
    return Comments.check_for_socket_comments({i: _comment(body, i) for i, body in enumerate(bodies, start=1)})


IGNORE_ALPHA = "@SocketSecurity ignore npm/alpha@1.0.0"
IGNORE_ALL = "@SocketSecurity ignore-all"
IGNORE_BETA = "@SocketSecurity ignore npm/beta@1.0.0"
IGNORE_NO_MATCH = "@SocketSecurity ignore npm/nomatch@9.9.9"


class TestIssuesFromTheApi:
    def test_field_is_set_only_when_the_api_sends_it(self, socket_api):
        _serve_diff_scan(
            socket_api,
            added=[
                _artifact(
                    "added",
                    "a1",
                    "alpha",
                    [
                        _alert("k-kept", "malware", after_ignore="error"),
                        _alert("k-lowered", "didYouMean", after_ignore="warn"),
                        _alert("k-removed", "envVars"),
                    ],
                )
            ],
        )

        diff = _diff(_core(socket_api))

        by_type = {alert.type: alert for alert in diff.new_alerts}
        assert by_type["malware"].action_after_pull_request_ignore == "error"
        assert by_type["didYouMean"].action_after_pull_request_ignore == "warn"
        assert "action_after_pull_request_ignore" not in vars(by_type["envVars"])
        assert ("GET", f"orgs/{ORG}/diff-scans/diff-1") in socket_api.requests

    def test_payload_without_the_field_gives_the_same_issues(self, socket_api):
        _serve_diff_scan(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1")])])
        without = _diff(_core(socket_api)).new_alerts
        _serve_diff_scan(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="error")])])
        with_field = _diff(_core(socket_api)).new_alerts

        assert len(without) == len(with_field) == 1
        kept = dict(vars(with_field[0]))
        assert kept.pop("action_after_pull_request_ignore") == "error"
        assert vars(without[0]) == kept

    def test_sightings_consolidate_to_the_blocking_one_with_the_strictest_after_ignore(self, socket_api):
        """A Block with no field and a Warn the ignore keeps end as a Block lowered to Warn."""
        _serve_diff_scan(
            socket_api,
            added=[
                _artifact("added", "a1", "alpha", [_alert("k1")]),
                _artifact("added", "a2", "alpha", [_alert("k2", action="warn", after_ignore="warn")]),
            ],
        )

        diff = _diff(_core(socket_api))

        assert len(diff.new_alerts) == 1
        alert = diff.new_alerts[0]
        assert alert.error and not alert.warn
        assert alert.action_after_pull_request_ignore == "warn"

        [lowered] = Comments.remove_alerts(_ignore(IGNORE_ALPHA), diff.new_alerts)
        assert lowered.warn and not lowered.error
        assert alert.error

    def test_streamed_full_scan_alerts_carry_the_field_through_the_sdk_dedupe(self, socket_api):
        """--strict-blocking reads existing alerts from the full-scan stream."""
        _serve_diff_scan(socket_api, unchanged=[_artifact("unchanged", "u1", "gamma")])
        socket_api.ndjson(
            f"orgs/{ORG}/full-scans/new",
            _scan_artifact("u1", "gamma", "wheel", [_alert("k1")]),
            _scan_artifact("u1", "gamma", "sdist", [_alert("k1", after_ignore="error")]),
        )

        diff = _diff(_core(socket_api, "--strict-blocking"))

        assert ("GET", f"orgs/{ORG}/full-scans/new") in socket_api.requests
        [existing] = diff.unchanged_alerts
        assert existing.pkg_name == "gamma"
        assert existing.action_after_pull_request_ignore == "error"
        assert Comments.remove_alerts(_ignore(IGNORE_ALL), diff.unchanged_alerts) == [existing]

    def test_streamed_diff_fallback_carries_the_field(self, socket_api):
        socket_api.json("POST", f"orgs/{ORG}/diff-scans/from-ids", {"error": {"message": "boom"}}, status=500)
        socket_api.json(
            "GET",
            f"orgs/{ORG}/full-scans/diff",
            {
                "before": {
                    "id": "head",
                    "repository_id": "r",
                    "branch": "main",
                    "organization_id": "o",
                    "committers": [],
                },
                "after": {
                    "id": "new",
                    "repository_id": "r",
                    "branch": "feature",
                    "organization_id": "o",
                    "committers": [],
                },
                "directDependenciesChanged": False,
                "diff_report_url": "",
                "artifacts": {name: [] for name in BUCKETS}
                | {
                    "added": [_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="warn")])],
                },
            },
        )

        diff = _diff(_core(socket_api))

        assert ("GET", f"orgs/{ORG}/full-scans/diff") in socket_api.requests
        assert [a.action_after_pull_request_ignore for a in diff.new_alerts] == ["warn"]


def _issue_with(after_ignore=None, *, error=True, warn=False, name="alpha"):
    issue = Issue(
        pkg_type="npm",
        pkg_name=name,
        pkg_version="1.0.0",
        type="malware",
        purl=f"{name}@1.0.0",
        key=f"k-{name}",
        error=error,
        warn=warn,
    )
    if after_ignore is not None:
        issue.action_after_pull_request_ignore = after_ignore
    return issue


class TestRemoveAlerts:
    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_absent_and_monitor_are_removed(self, command):
        assert Comments.remove_alerts(_ignore(command), [_issue_with(), _issue_with("monitor")]) == []

    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_kept_block_is_the_same_object(self, command):
        alert = _issue_with("error")
        [kept] = Comments.remove_alerts(_ignore(command), [alert])
        assert kept is alert

    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_block_lowered_to_warn_is_a_copy(self, command):
        alert = _issue_with("warn")
        [lowered] = Comments.remove_alerts(_ignore(command), [alert])
        assert lowered is not alert
        assert (lowered.error, lowered.warn) == (False, True)
        assert (alert.error, alert.warn) == (True, False)
        assert lowered != alert

    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_warn_that_stays_warn_is_the_same_object(self, command):
        alert = _issue_with("warn", error=False, warn=True)
        [kept] = Comments.remove_alerts(_ignore(command), [alert])
        assert kept is alert

    def test_unmatched_alerts_are_untouched(self):
        other = _issue_with(name="beta")
        assert Comments.remove_alerts(_ignore(IGNORE_ALPHA), [other]) == [other]

    def test_ignore_all_without_the_field_logs_nothing_per_alert(self, caplog):
        with caplog.at_level("INFO", logger="socketcli"):
            Comments.remove_alerts(_ignore(IGNORE_ALL), [_issue_with(), _issue_with(name="beta")])
        assert not [r for r in caplog.records if "alpha" in r.getMessage() or "beta" in r.getMessage()]


def _run_pull_request(monkeypatch, socket_api, *commands, extra_args=()):
    """A pull request run; ignore comments get ids 1, 2, ..."""
    argv = [
        "socketcli",
        "--api-token",
        "test",
        "--scm",
        "github",
        "--repo",
        "repo",
        "--branch",
        "feature",
        "--pr-number",
        "42",
        "--files",
        '["package.json"]',
        *extra_args,
    ]
    monkeypatch.setattr(sys, "argv", argv)
    for key, value in {
        "GH_API_TOKEN": "test",
        "GITHUB_EVENT_NAME": "pull_request",
        "EVENT_ACTION": "synchronize",
        "GITHUB_REPOSITORY": "acme/repo",
        "DEFAULT_BRANCH": "false",
    }.items():
        monkeypatch.setenv(key, value)

    raw_comments = {i: _comment(body, i) for i, body in enumerate(commands, start=1)}
    raw_comments[100] = _comment("<!-- socket-security-comment-actions -->", comment_id=100)
    monkeypatch.setattr(
        Github,
        "get_comments_for_pr",
        lambda self: Comments.check_for_socket_comments(
            raw_comments,
            is_authorized=lambda comment: True,
        ),
    )
    posted = Mock()
    monkeypatch.setattr(Github, "add_socket_comments", posted)
    monkeypatch.setattr(Github, "comment_reaction_exists", Mock(return_value=False))
    reaction = Mock()
    monkeypatch.setattr(Github, "post_reaction", reaction)
    monkeypatch.setenv("RUN_ENVIRONMENT", "dev")
    monkeypatch.setattr(socketcli, "SocketConfig", functools.partial(SocketConfig, api_url=socket_api.base_url))
    monkeypatch.setattr(socketcli, "build_socket_sdk", lambda config: socket_api.sdk())
    client = Mock()
    monkeypatch.setattr(socketcli, "CliClient", Mock(return_value=client))
    monkeypatch.setattr(socketcli, "StreamingLogs", lambda **kwargs: nullcontext(Mock()))
    monkeypatch.setattr(socketcli, "apply_git_context", lambda config: (False, None))
    monkeypatch.setattr(socketcli.Core, "resolve_base_full_scan_id", Mock(return_value="head"))
    monkeypatch.setattr(socketcli.Core, "create_full_scan", Mock(return_value=SimpleNamespace(id="new")))
    monkeypatch.setattr(socketcli.Core, "has_manifest_files", Mock(return_value=True))
    handle_output = Mock()
    monkeypatch.setattr(socketcli.OutputHandler, "handle_output", handle_output)

    with pytest.raises(SystemExit) as result:
        socketcli.cli()

    events = client.post_telemetry_events.call_args.args[1] if client.post_telemetry_events.called else []
    return SimpleNamespace(
        code=result.value.code,
        events=events,
        reacted=[call.args[0] for call in reaction.call_args_list],
        new_alerts=handle_output.call_args.args[0].new_alerts,
        diff=handle_output.call_args.args[0],
        security_comment=posted.call_args.args[0] if posted.called else None,
    )


class TestPullRequestRun:
    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_without_the_field_the_ignore_removes_the_block(self, monkeypatch, socket_api, command):
        _serve_diff_scan(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1")])])

        run = _run_pull_request(monkeypatch, socket_api, command)

        assert run.code == 0
        assert run.new_alerts == []
        assert [e["alert_action"] for e in run.events] == ["error"]
        assert run.reacted

    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_kept_block_fails_and_is_not_counted_as_ignored(self, monkeypatch, socket_api, command):
        _serve_diff_scan(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="error")])])

        run = _run_pull_request(monkeypatch, socket_api, command)

        assert run.code == 1
        assert [(a.error, a.warn) for a in run.new_alerts] == [(True, False)]
        assert run.events == []
        assert not run.reacted

    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_block_lowered_to_warn_passes_and_counts_as_ignored(self, monkeypatch, socket_api, command):
        _serve_diff_scan(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="warn")])])

        run = _run_pull_request(monkeypatch, socket_api, command)

        assert run.code == 0
        assert [(a.error, a.warn) for a in run.new_alerts] == [(False, True)]
        assert [e["alert_action"] for e in run.events] == ["error"]
        assert run.reacted

    def test_gitlab_report_keeps_the_kept_and_lowered_blocks(self, monkeypatch, socket_api):
        _serve_diff_scan(
            socket_api,
            added=[
                _artifact("added", "a1", "alpha", [_alert("k1", after_ignore="error")]),
                _artifact("added", "a2", "beta", [_alert("k2", after_ignore="warn")]),
                _artifact("added", "a3", "gamma", [_alert("k3")]),
            ],
        )

        run = _run_pull_request(monkeypatch, socket_api, IGNORE_ALL)

        report = Messages.create_security_comment_gitlab(run.diff)
        assert sorted(v["message"].split(":")[0] for v in report["vulnerabilities"]) == ["alpha@1.0.0", "beta@1.0.0"]

    def test_monitor_after_ignore_is_removed(self, monkeypatch, socket_api):
        _serve_diff_scan(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="monitor")])])

        run = _run_pull_request(monkeypatch, socket_api, IGNORE_ALPHA)

        assert run.code == 0
        assert run.new_alerts == []
        assert [e["alert_action"] for e in run.events] == ["error"]

    def test_ignore_of_a_monitor_outcome_gets_a_reaction_and_an_unrelated_one_does_not(self, monkeypatch, socket_api):
        _serve_diff_scan(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="monitor")])])

        run = _run_pull_request(monkeypatch, socket_api, IGNORE_ALPHA, IGNORE_NO_MATCH)

        assert run.reacted == [1]
        assert [e["artifact_purl"] for e in run.events] == ["alpha@1.0.0"]

    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_warn_that_stays_warn_is_not_counted_as_ignored(self, monkeypatch, socket_api, command):
        _serve_diff_scan(
            socket_api,
            added=[
                _artifact("added", "a1", "alpha", [_alert("k1", action="warn", after_ignore="warn")]),
            ],
        )

        run = _run_pull_request(monkeypatch, socket_api, command)

        assert run.code == 0
        assert [(a.error, a.warn) for a in run.new_alerts] == [(False, True)]
        assert run.events == []
        assert not run.reacted

    def test_only_an_ignore_that_changed_an_alert_gets_a_reaction(self, monkeypatch, socket_api):
        _serve_diff_scan(
            socket_api,
            added=[
                _artifact("added", "a1", "alpha", [_alert("k1", after_ignore="error")]),
                _artifact("added", "a2", "beta", [_alert("k2")]),
            ],
        )

        run = _run_pull_request(monkeypatch, socket_api, IGNORE_ALPHA, IGNORE_BETA)

        assert run.code == 1
        assert run.reacted == [2]
        assert [e["artifact_purl"] for e in run.events] == ["beta@1.0.0"]

    def test_ignore_all_that_changed_an_alert_gets_a_reaction(self, monkeypatch, socket_api):
        _serve_diff_scan(
            socket_api,
            added=[
                _artifact("added", "a1", "alpha", [_alert("k1", after_ignore="error")]),
                _artifact("added", "a2", "beta", [_alert("k2")]),
            ],
        )

        run = _run_pull_request(monkeypatch, socket_api, IGNORE_ALL)

        assert run.reacted == [1]

    def test_ignore_of_a_lowered_block_gets_a_reaction(self, monkeypatch, socket_api):
        _serve_diff_scan(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="warn")])])

        run = _run_pull_request(monkeypatch, socket_api, IGNORE_ALPHA, IGNORE_NO_MATCH)

        assert run.code == 0
        assert run.reacted == [1]
        assert [e["artifact_purl"] for e in run.events] == ["alpha@1.0.0"]

    def test_strict_blocking_keeps_an_existing_block(self, monkeypatch, socket_api):
        _serve_diff_scan(socket_api, unchanged=[_artifact("unchanged", "u1", "alpha")])
        socket_api.ndjson(
            f"orgs/{ORG}/full-scans/new",
            _scan_artifact("u1", "alpha", "wheel", [_alert("k1", after_ignore="error")]),
        )

        run = _run_pull_request(monkeypatch, socket_api, IGNORE_ALPHA, extra_args=("--strict-blocking",))

        assert run.code == 1
        assert run.events == []

    def test_strict_blocking_without_the_field_removes_an_existing_block(self, monkeypatch, socket_api):
        _serve_diff_scan(socket_api, unchanged=[_artifact("unchanged", "u1", "alpha")])
        socket_api.ndjson(f"orgs/{ORG}/full-scans/new", _scan_artifact("u1", "alpha", "wheel", [_alert("k1")]))

        run = _run_pull_request(monkeypatch, socket_api, IGNORE_ALPHA, extra_args=("--strict-blocking",))

        assert run.code == 0
        assert [e["alert_action"] for e in run.events] == ["error"]


def _license(key, action="error", after_ignore=None):
    alert = _alert(key, "licenseSpdxDisj", action=action, after_ignore=after_ignore)
    alert["category"] = "license"
    alert["severity"] = "low"
    return alert


def _render(socket_api, *args, **buckets):
    _serve_diff_scan(socket_api, **buckets)
    core = _core(socket_api, *args)
    diff = _diff(core)
    diff.diff_url = "https://socket.dev/dashboard/org/acme/diff/head/new"
    return Messages.security_comment_template(diff, core.cli_config), diff


def _v1_comments(socket_api):
    """Payloads without the field; their comments must match what main renders."""
    small, _ = _render(
        socket_api,
        "--strict-blocking",
        added=[
            _artifact("added", "a1", "alpha", [_alert("k1"), _alert("k2", "didYouMean", action="warn")]),
            _artifact("added", "a2", "lic", [_license("k3"), _license("k4", action="warn")]),
        ],
        unchanged=[_artifact("unchanged", "u1", "gamma", [_alert("k5")])],
    )
    truncated, _ = _render(
        socket_api,
        added=[_artifact("added", f"a{i}", f"pkg{i}", [_alert(f"k{i}")]) for i in range(60)]
        + [_artifact("added", "lic", "lic", [_license("k-lic")])],
    )
    return {
        "v1_security_comment.html": small,
        "v1_truncated_security_comment.html": truncated,
        "v1_security_comment_after_named_ignore.html": _process(small, IGNORE_ALPHA),
        "v1_truncated_security_comment_after_ignore_all.html": _process(truncated, IGNORE_ALL),
    }


def _section(body, marker):
    start = body.index(f"<!-- start-socket-alert-{marker} -->")
    end = body.index(f"<!-- end-socket-alert-{marker} -->", start)
    return body[start:end]


def _security(body):
    return _comment(body, comment_id=100)


def _process(body, command):
    security = _security(body)
    comments = Comments.check_for_socket_comments({100: security, 1: _comment(command, 1)})
    return Comments.process_security_comment(security, comments)


class TestPullRequestComment:
    def test_comment_without_the_field_matches_main(self, socket_api):
        """The golden files are regenerated from main's code, never from this branch's."""
        for name, body in _v1_comments(socket_api).items():
            assert body == (GOLDEN_DIR / name).read_text(), name
        assert Messages.NEW_ALERTS_TRUNCATED_MARKER in (GOLDEN_DIR / "v1_truncated_security_comment.html").read_text()

    def test_kept_block_has_its_own_marker_and_no_ignore_line(self, socket_api):
        body, _ = _render(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="error")])])

        section = _section(body, Messages.KEPT_ERROR_ALERT_MARKER)
        assert "<td><strong>Block</strong></td>" in section
        assert "@SocketSecurity ignore" not in body
        assert "start-socket-alert-alpha@1.0.0" not in body

    def test_block_an_ignore_lowers_is_marked_lowered_and_keeps_its_ignore_line(self, socket_api):
        """A row that still shows Block is never marked kept-warn, so it holds the GitLab status."""
        body, _ = _render(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="warn")])])

        section = _section(body, Messages.LOWERED_WARN_ALERT_MARKER)
        assert "<td><strong>Block</strong></td>" in section
        assert "@SocketSecurity ignore npm/alpha@1.0.0" in section
        assert f"start-socket-alert-{Messages.KEPT_WARN_ALERT_MARKER}" not in body

    def test_warn_that_stays_warn_is_marked_kept_warn_without_an_ignore_line(self, socket_api):
        body, _ = _render(
            socket_api,
            added=[
                _artifact("added", "a1", "alpha", [_alert("k1", action="warn", after_ignore="warn")]),
            ],
        )

        section = _section(body, Messages.KEPT_WARN_ALERT_MARKER)
        assert "<td><strong>Warn</strong></td>" in section
        assert "@SocketSecurity ignore" not in body

    @staticmethod
    def _license_group(*members):
        """Render one two-member license row; sightings from the API would consolidate to one Issue."""
        alerts = []
        for title, error, after_ignore in members:
            alert = Issue(
                pkg_type="npm",
                pkg_name="lic",
                pkg_version="1.0.0",
                type="licenseSpdxDisj",
                purl="lic@1.0.0",
                key=f"k-{title}",
                title=title,
                severity="low",
                manifests="package.json",
                url="https://socket.dev/npm/package/lic",
                error=error,
                warn=not error,
            )
            if after_ignore is not None:
                alert.action_after_pull_request_ignore = after_ignore
            alerts.append(alert)
        diff = Diff(id="new", new_alerts=alerts)
        diff.diff_url = "https://socket.dev/dashboard/org/acme/diff/head/new"
        body = Messages.security_comment_template(diff, CliConfig.from_args(["--api-token", "test"]))
        assert body.count("<!-- start-socket-alert-") == 1
        assert "GPL" in body and "MPL" in body
        return body

    def test_license_group_follows_its_strictest_member(self):
        kept = self._license_group(("MPL", False, None), ("GPL", True, "error"))
        lowered = self._license_group(("MPL", True, None), ("GPL", False, "warn"))
        lowered_block = self._license_group(("MPL", False, None), ("GPL", True, "warn"))
        removed = self._license_group(("MPL", False, None), ("GPL", True, None))

        assert "@SocketSecurity ignore" not in _section(kept, Messages.KEPT_ERROR_ALERT_MARKER)
        for body in (lowered, lowered_block):
            section = _section(body, Messages.LOWERED_WARN_ALERT_MARKER)
            assert "<td><strong>Block</strong></td>" in section
            assert "@SocketSecurity ignore npm/lic@1.0.0" in section
        assert "start-socket-alert-lic@1.0.0" in removed
        assert "@SocketSecurity ignore npm/lic@1.0.0" in removed

    def test_pipeline_run_after_the_ignore_shows_the_lowered_row_as_warn(self, monkeypatch, socket_api):
        _serve_diff_scan(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="warn")])])

        run = _run_pull_request(monkeypatch, socket_api, IGNORE_ALPHA)

        section = _section(run.security_comment, Messages.KEPT_WARN_ALERT_MARKER)
        assert "<td><strong>Warn</strong></td>" in section

    def test_truncation_notes_kept_rows_it_cut(self, socket_api):
        filler = [_artifact("added", f"a{i}", f"pkg{i}", [_alert(f"k{i}")]) for i in range(60)]
        body, _ = _render(
            socket_api,
            added=[
                *filler,
                _artifact("added", "kept", "kept", [_license("k-kept", after_ignore="error")]),
                _artifact("added", "lowered", "lowered", [_license("k-lowered", after_ignore="warn")]),
            ],
        )

        assert len(body.encode()) <= Messages.SECURITY_COMMENT_SIZE_BUDGET
        assert Messages.NEW_ALERTS_TRUNCATED_MARKER in body
        assert Messages.KEPT_ERROR_ALERTS_TRUNCATED_MARKER in body
        assert Messages.LOWERED_WARN_ALERTS_TRUNCATED_MARKER in body
        assert "start-socket-alert-kept-error" not in body

    def test_truncation_without_kept_rows_cut_adds_no_kept_marker(self, socket_api):
        filler = [_artifact("added", f"a{i}", f"pkg{i}", [_alert(f"k{i}")]) for i in range(60)]
        body, _ = _render(
            socket_api,
            added=[_artifact("added", "kept", "kept", [_alert("k-kept", after_ignore="error")]), *filler],
        )

        assert Messages.NEW_ALERTS_TRUNCATED_MARKER in body
        assert "start-socket-alert-kept-error" in body
        assert Messages.KEPT_ERROR_ALERTS_TRUNCATED_MARKER not in body
        assert Messages.LOWERED_WARN_ALERTS_TRUNCATED_MARKER not in body


class TestCommentOnlyFlow:
    @pytest.fixture
    def kept_rows_body(self, socket_api):
        body, _ = _render(
            socket_api,
            added=[
                _artifact(
                    "added",
                    "a1",
                    "alpha",
                    [
                        _alert("k1", after_ignore="error"),
                        _alert("k2", "didYouMean", after_ignore="warn"),
                        _alert("k3", "envVars", action="warn", after_ignore="warn"),
                    ],
                ),
                _artifact("added", "a2", "beta", [_alert("k4")]),
            ],
        )
        return body

    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_kept_rows_are_never_removed_or_rewritten(self, kept_rows_body, command):
        new_body = _process(kept_rows_body, command)

        for marker in Messages.KEPT_ALERT_MARKERS:
            assert _section(new_body, marker) == _section(kept_rows_body, marker)

    def test_named_ignore_still_removes_other_rows(self, kept_rows_body):
        new_body = _process(kept_rows_body, "@SocketSecurity ignore npm/beta@1.0.0")

        assert "start-socket-alert-beta@1.0.0" not in new_body

    def test_older_cli_parser_keeps_kept_rows_under_a_typed_ignore(self):
        """Older CLIs remove a section only when matches_alert_marker matches it."""
        for marker in Messages.KEPT_ALERT_MARKERS:
            for name, version in ((marker, "1"), (marker, "*"), (f"npm/{marker}", "*")):
                assert not Comments.matches_alert_marker(marker, [(name, version)])

    def test_truncated_comment_keeps_its_table_under_ignore_all(self, socket_api):
        filler = [_artifact("added", f"a{i}", f"pkg{i}", [_alert(f"k{i}")]) for i in range(60)]
        body, _ = _render(
            socket_api,
            added=[*filler, _artifact("added", "kept", "kept", [_license("k-kept", after_ignore="error")])],
        )

        new_body = _process(body, IGNORE_ALL)

        assert "No dependency alerts to report" not in new_body
        assert Messages.KEPT_ERROR_ALERTS_TRUNCATED_MARKER in new_body

    def test_comment_without_kept_rows_is_processed_as_before(self, socket_api):
        body, _ = _render(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1")])])

        assert "No dependency alerts to report" in _process(body, IGNORE_ALL)
        assert "No dependency alerts to report" in _process(body, IGNORE_ALPHA)


class TestTruncatedRequiredWarn:
    @pytest.fixture
    def body(self, socket_api):
        filler = [_artifact("added", f"a{i}", f"pkg{i}", [_alert(f"k{i}")]) for i in range(60)]
        body, _ = _render(
            socket_api,
            added=[*filler, _artifact("added", "req", "req", [_license("k-req", action="warn", after_ignore="warn")])],
        )
        assert Messages.KEPT_WARN_ALERTS_TRUNCATED_MARKER in body
        assert f"start-socket-alert-{Messages.KEPT_WARN_ALERT_MARKER}" not in body
        assert len(body.encode()) <= Messages.SECURITY_COMMENT_SIZE_BUDGET
        return body

    def test_ignore_all_keeps_the_table(self, body):
        new_body = _process(body, IGNORE_ALL)

        assert "No dependency alerts to report" not in new_body
        assert Messages.KEPT_WARN_ALERTS_TRUNCATED_MARKER in new_body
        assert "start-socket-alert-pkg0@1.0.0" not in new_body

    def test_gitlab_ignore_all_keeps_the_table_without_posting_status(self, monkeypatch, socket_api, body):
        run = _run_gitlab_comment_event(monkeypatch, socket_api, body, IGNORE_ALL)

        assert "No dependency alerts to report" not in run.updated_body
        assert Messages.KEPT_WARN_ALERTS_TRUNCATED_MARKER in run.updated_body
        assert run.statuses == []


class TestExistingRequiredWarn:
    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_existing_warn_that_stays_warn_is_the_same_object(self, socket_api, command):
        _serve_diff_scan(socket_api, unchanged=[_artifact("unchanged", "u1", "alpha")])
        socket_api.ndjson(
            f"orgs/{ORG}/full-scans/new",
            _scan_artifact("u1", "alpha", "wheel", [_alert("k1", action="warn", after_ignore="warn")]),
        )
        diff = _diff(_core(socket_api, "--strict-blocking"))

        [existing] = diff.unchanged_alerts
        [kept] = Comments.remove_alerts(_ignore(command), diff.unchanged_alerts)
        assert kept is existing


COMMENT_ONLY_ENV = {
    "github": {
        "GH_API_TOKEN": "synthetic",
        "GITHUB_EVENT_NAME": "issue_comment",
        "EVENT_ACTION": "created",
        "GITHUB_REPOSITORY": "acme/repo",
        "DEFAULT_BRANCH": "false",
    },
    "gitlab": {
        "GITLAB_TOKEN": "synthetic",
        "CI_PIPELINE_SOURCE": "issue_comment",
        "CI_MERGE_REQUEST_IID": "7",
        "CI_MERGE_REQUEST_PROJECT_ID": "1",
        "CI_API_V4_URL": "http://127.0.0.1:9/api/v4",
        "CI_PROJECT_NAME": "repo",
        "CI_COMMIT_SHA": "abc",
        "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "feature",
        "CI_DEFAULT_BRANCH": "main",
    },
}


def _run_comment_only(monkeypatch, socket_api, scm, security_body, *commands, extra_args=()):
    """A comment event that only rewrites the security comment; ignore comments get ids 1, 2, ..."""
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "socketcli",
            "--api-token",
            "test",
            "--scm",
            scm,
            "--repo",
            "repo",
            "--branch",
            "feature",
            *(("--pr-number", "42") if scm == "github" else ("--enable-commit-status",)),
            *extra_args,
        ],
    )
    for key, value in {**COMMENT_ONLY_ENV[scm], "RUN_ENVIRONMENT": "dev"}.items():
        monkeypatch.setenv(key, value)

    adapter = Github if scm == "github" else Gitlab
    raw_comments = {} if security_body is None else {100: _security(security_body)}
    raw_comments.update({i: _comment(body, i) for i, body in enumerate(commands, start=1)})
    get_comments = Mock(
        side_effect=lambda: Comments.check_for_socket_comments(
            raw_comments,
            is_authorized=lambda comment: True,
        )
    )
    monkeypatch.setattr(adapter, "get_comments_for_pr", lambda self: get_comments())
    update_comment = Mock()
    monkeypatch.setattr(adapter, "update_comment", update_comment)
    reaction = Mock()
    if scm == "github":
        monkeypatch.setattr(Github, "comment_reaction_exists", Mock(return_value=False))
        monkeypatch.setattr(Github, "post_reaction", reaction)
    else:
        monkeypatch.setattr(Gitlab, "has_thumbsup_reaction", Mock(return_value=False))
        monkeypatch.setattr(Gitlab, "post_thumbsup_reaction", reaction)
        monkeypatch.setattr(Gitlab, "enable_merge_pipeline_check", Mock())
    set_commit_status = Mock()
    if scm == "gitlab":
        monkeypatch.setattr(Gitlab, "set_commit_status", set_commit_status)
    monkeypatch.setattr(socketcli, "SocketConfig", functools.partial(SocketConfig, api_url=socket_api.base_url))
    monkeypatch.setattr(socketcli, "build_socket_sdk", lambda config: socket_api.sdk())
    client = Mock()
    monkeypatch.setattr(socketcli, "CliClient", Mock(return_value=client))
    monkeypatch.setattr(socketcli, "StreamingLogs", lambda **kwargs: nullcontext(Mock()))
    monkeypatch.setattr(socketcli, "apply_git_context", lambda config: (False, None))
    scan = Mock()
    monkeypatch.setattr(socketcli.Core, "create_new_diff", scan)

    with pytest.raises(SystemExit) as result:
        socketcli.cli()

    scan.assert_not_called()
    return SimpleNamespace(
        code=result.value.code,
        fetched=get_comments.called,
        statuses=[call.args[0] for call in set_commit_status.call_args_list],
        updated_body=update_comment.call_args.args[0] if update_comment.called else None,
        reacted=[call.args[0] for call in reaction.call_args_list],
        events=_stable(event for call in client.post_telemetry_events.call_args_list for event in call.args[1]),
    )


def _run_gitlab_comment_event(monkeypatch, socket_api, security_body, command, *, extra_args=()):
    return _run_comment_only(monkeypatch, socket_api, "gitlab", security_body, command, extra_args=extra_args)


def _stable(events):
    return [{k: v for k, v in event.items() if k not in ("event_id", "event_sender_created_at")} for event in events]


def _v1_ignore_runs(monkeypatch, socket_api):
    """Reactions and telemetry for payloads without the field; they must match what main sends."""
    comments = _v1_comments(socket_api)
    runs = {}
    for name, args in (("pull_request", ()), ("pull_request_strict", ("--strict-blocking",))):
        _serve_diff_scan(
            socket_api,
            added=[
                _artifact("added", "a1", "alpha", [_alert("k1"), _alert("k2", "didYouMean", action="warn")]),
                _artifact("added", "a2", "beta", [_alert("k3")]),
            ],
            unchanged=[_artifact("unchanged", "u1", "gamma")],
        )
        socket_api.ndjson(f"orgs/{ORG}/full-scans/new", _scan_artifact("u1", "gamma", "wheel", [_alert("k4")]))
        run = _run_pull_request(
            monkeypatch,
            socket_api,
            IGNORE_ALPHA,
            IGNORE_NO_MATCH,
            "@SocketSecurity ignore npm/gamma@1.0.0",
            extra_args=args,
        )
        runs[f"github/{name}"] = {"code": run.code, "reacted": run.reacted, "events": _stable(run.events)}
    for scm in ("github", "gitlab"):
        for name, body, commands in (
            ("named", comments["v1_security_comment.html"], (IGNORE_ALPHA, IGNORE_NO_MATCH)),
            ("ignore_all", comments["v1_truncated_security_comment.html"], (IGNORE_ALL,)),
        ):
            run = _run_comment_only(monkeypatch, socket_api, scm, body, *commands)
            runs[f"{scm}/{name}"] = {"code": run.code, "reacted": run.reacted, "events": run.events}
    return runs


class TestCommentOnlyIgnoreCounting:
    @pytest.fixture
    def kept_body(self, socket_api):
        body, _ = _render(socket_api, added=[_artifact("added", "a1", "alpha", [_alert("k1", after_ignore="error")])])
        assert f"start-socket-alert-{Messages.KEPT_ERROR_ALERT_MARKER}" in body
        return body

    @pytest.fixture
    def kept_and_removable_body(self, socket_api):
        body, _ = _render(
            socket_api,
            added=[
                _artifact("added", "a1", "alpha", [_alert("k1", after_ignore="error")]),
                _artifact("added", "a2", "beta", [_alert("k2")]),
            ],
        )
        assert "start-socket-alert-beta@1.0.0" in body
        return body

    @pytest.mark.parametrize("scm", ["github", "gitlab"])
    @pytest.mark.parametrize("command", [IGNORE_ALPHA, IGNORE_ALL])
    def test_ignore_that_removes_no_row_gets_no_reaction_or_event(
        self, monkeypatch, socket_api, kept_body, scm, command
    ):
        run = _run_comment_only(monkeypatch, socket_api, scm, kept_body, command)

        assert run.code == 0
        assert run.reacted == []
        assert run.events == []
        assert _section(run.updated_body, Messages.KEPT_ERROR_ALERT_MARKER) == _section(
            kept_body, Messages.KEPT_ERROR_ALERT_MARKER
        )

    @pytest.mark.parametrize("scm", ["github", "gitlab"])
    def test_ignore_that_removes_a_row_keeps_its_reaction_and_event(
        self,
        monkeypatch,
        socket_api,
        kept_and_removable_body,
        scm,
    ):
        run = _run_comment_only(monkeypatch, socket_api, scm, kept_and_removable_body, IGNORE_ALPHA, IGNORE_BETA)

        assert run.code == 0
        assert run.reacted == [2]
        assert [(e["artifact_input"], e["ignore_all"]) for e in run.events] == [("npm/beta@1.0.0", False)]
        assert "start-socket-alert-beta@1.0.0" not in run.updated_body

    @pytest.mark.parametrize("scm", ["github", "gitlab"])
    def test_ignore_all_that_removes_a_row_keeps_its_reaction_and_event(
        self,
        monkeypatch,
        socket_api,
        kept_and_removable_body,
        scm,
    ):
        run = _run_comment_only(monkeypatch, socket_api, scm, kept_and_removable_body, IGNORE_ALL)

        assert run.reacted == [1]
        assert [e["ignore_all"] for e in run.events] == [True]

    @pytest.mark.parametrize("scm", ["github", "gitlab"])
    def test_ignore_all_over_a_truncated_kept_table_gets_no_reaction_or_event(self, monkeypatch, socket_api, scm):
        body, _ = _render(
            socket_api,
            added=[_artifact("added", f"a{i}", f"pkg{i}", [_alert(f"k{i}", after_ignore="error")]) for i in range(85)],
        )
        assert Messages.NEW_ALERTS_TRUNCATED_MARKER in body
        assert Messages.KEPT_ERROR_ALERTS_TRUNCATED_MARKER in body
        assert "start-socket-alert-pkg" not in body

        run = _run_comment_only(monkeypatch, socket_api, scm, body, IGNORE_ALL)

        assert run.reacted == []
        assert run.events == []
        assert run.updated_body == Messages.normalize_comment_html(body)

    def test_v1_reactions_and_telemetry_match_main(self, monkeypatch, socket_api):
        """The golden file is regenerated from main's code, never from this branch's."""
        golden = json.loads((GOLDEN_DIR / "v1_ignore_reactions_and_telemetry.json").read_text())

        assert _v1_ignore_runs(monkeypatch, socket_api) == golden
        assert golden["github/named"]["reacted"] == [1, 2]
        assert 2 in golden["github/pull_request"]["reacted"]


def _gitlab_body(socket_api, *alerts):
    body, _ = _render(socket_api, added=[_artifact("added", "a1", "alpha", list(alerts))])
    return body


class TestGitlabCommentOnlyStatus:
    def test_ordinary_comment_on_a_lowered_row_posts_no_status(self, monkeypatch, socket_api):
        body = _gitlab_body(socket_api, _alert("k1", after_ignore="warn"))

        run = _run_gitlab_comment_event(monkeypatch, socket_api, body, "LGTM")

        assert run.code == 0
        assert run.statuses == []

    def test_matching_ignore_on_a_lowered_row_posts_no_status(self, monkeypatch, socket_api):
        body = _gitlab_body(socket_api, _alert("k1", after_ignore="warn"))

        run = _run_gitlab_comment_event(monkeypatch, socket_api, body, IGNORE_ALPHA)

        assert run.statuses == []
        marker = Messages.LOWERED_WARN_ALERT_MARKER
        assert _section(run.updated_body, marker) == _section(body, marker)

    @pytest.mark.parametrize("command", ["LGTM", IGNORE_ALPHA, IGNORE_ALL])
    def test_kept_block_posts_no_status(self, monkeypatch, socket_api, command):
        body = _gitlab_body(socket_api, _alert("k1", after_ignore="error"))

        assert _run_gitlab_comment_event(monkeypatch, socket_api, body, command).statuses == []

    @pytest.mark.parametrize("command", ["LGTM", IGNORE_ALPHA])
    def test_no_security_comment_posts_no_status(self, monkeypatch, socket_api, command):
        assert _run_gitlab_comment_event(monkeypatch, socket_api, None, command).statuses == []

    @pytest.mark.parametrize("command", ["LGTM", IGNORE_ALL])
    def test_truncation_marker_alone_posts_no_status(self, monkeypatch, socket_api, command):
        filler = [_artifact("added", f"a{i}", f"pkg{i}", [_alert(f"k{i}")]) for i in range(60)]
        body, _ = _render(
            socket_api,
            added=[*filler, _artifact("added", "kept", "kept", [_license("k-kept", after_ignore="warn")])],
        )
        assert Messages.LOWERED_WARN_ALERTS_TRUNCATED_MARKER in body
        assert "start-socket-alert-kept-error" not in body
        assert "start-socket-alert-lowered-warn" not in body

        assert _run_gitlab_comment_event(monkeypatch, socket_api, body, command).statuses == []

    @pytest.mark.parametrize("command", ["LGTM", IGNORE_ALPHA])
    def test_kept_warn_only_posts_no_status(self, monkeypatch, socket_api, command):
        body = _gitlab_body(socket_api, _alert("k1", action="warn", after_ignore="warn"))

        assert _run_gitlab_comment_event(monkeypatch, socket_api, body, command).statuses == []

    @pytest.mark.parametrize("command", ["LGTM", IGNORE_ALPHA, IGNORE_ALL])
    def test_legacy_comment_leaves_status_to_scan_job(self, monkeypatch, socket_api, command):
        body = _gitlab_body(socket_api, _alert("k1"))

        assert _run_gitlab_comment_event(monkeypatch, socket_api, body, command).statuses == []

    def test_disable_ignore_reads_no_comments_and_posts_no_status(self, monkeypatch, socket_api):
        body = _gitlab_body(socket_api, _alert("k1", after_ignore="warn"))

        run = _run_gitlab_comment_event(monkeypatch, socket_api, body, "LGTM", extra_args=("--disable-ignore",))

        assert not run.fetched
        assert run.statuses == []
