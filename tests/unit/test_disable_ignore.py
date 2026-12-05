"""Tests for the --disable-ignore flag."""

import sys
from contextlib import nullcontext
from dataclasses import dataclass
from unittest.mock import MagicMock, Mock

import pytest

from socketsecurity import socketcli
from socketsecurity.config import CliConfig
from socketsecurity.core.classes import Comment, Diff, Issue
from socketsecurity.core.messages import Messages
from socketsecurity.core.scm.github import Github
from socketsecurity.core.scm_comments import Comments

# --- CLI flag parsing tests ---


class TestDisableIgnoreFlag:
    def test_flag_defaults_to_false(self):
        config = CliConfig.from_args(["--api-token", "test"])
        assert config.disable_ignore is False

    def test_flag_parsed_with_dashes(self):
        config = CliConfig.from_args(["--api-token", "test", "--disable-ignore"])
        assert config.disable_ignore is True

    def test_flag_parsed_with_underscores(self):
        config = CliConfig.from_args(["--api-token", "test", "--disable_ignore"])
        assert config.disable_ignore is True

    def test_flag_independent_of_disable_blocking(self):
        config = CliConfig.from_args(
            [
                "--api-token",
                "test",
                "--disable-ignore",
                "--disable-blocking",
            ]
        )
        assert config.disable_ignore is True
        assert config.disable_blocking is True


# --- Alert suppression tests ---


def _make_alert(**overrides) -> Issue:
    defaults = {
        "pkg_name": "lodash",
        "pkg_version": "4.17.21",
        "pkg_type": "npm",
        "severity": "high",
        "title": "Known Malware",
        "description": "Test description",
        "type": "malware",
        "url": "https://socket.dev/test",
        "manifests": "package.json",
        "props": {},
        "key": "test-key",
        "purl": "pkg:npm/lodash@4.17.21",
        "error": True,
        "warn": False,
        "ignore": False,
        "monitor": False,
        "suggestion": "Remove this package",
        "next_step_title": "Next steps",
        "emoji": "🚨",
    }
    defaults.update(overrides)
    return Issue(**defaults)


def _make_comment(body: str, comment_id: int = 1) -> Comment:
    return Comment(
        id=comment_id,
        body=body,
        body_list=body.split("\n"),
        reactions={"+1": 0},
        user={"login": "test-user", "id": 123},
    )


class TestRemoveAlertsRespectedByFlag:
    """Verify that Comments.remove_alerts behaves correctly so the
    disable_ignore conditional in socketcli.py has the right effect."""

    def test_remove_alerts_suppresses_matching_alert(self):
        """Without --disable-ignore, matching alerts are removed."""
        alert = _make_alert()
        ignore_comment = _make_comment("SocketSecurity ignore npm/lodash@4.17.21")
        comments = Comments.check_for_socket_comments({ignore_comment.id: ignore_comment})
        result = Comments.remove_alerts(comments, [alert])
        assert len(result) == 0

    def test_bare_package_name_remains_supported(self):
        alert = _make_alert()
        ignore_comment = _make_comment("SocketSecurity ignore lodash@4.17.21")
        comments = Comments.check_for_socket_comments({ignore_comment.id: ignore_comment})

        assert Comments.remove_alerts(comments, [alert]) == []

    def test_scoped_package_name_is_parsed_from_the_right(self):
        alert = _make_alert(
            pkg_name="@socketsecurity/example",
            purl="pkg:npm/@socketsecurity/example@4.17.21",
        )
        ignore_comment = _make_comment("SocketSecurity ignore npm/@socketsecurity/example@4.17.21")
        comments = Comments.check_for_socket_comments({ignore_comment.id: ignore_comment})

        assert Comments.remove_alerts(comments, [alert]) == []

    def test_a_scope_is_not_mistaken_for_an_ecosystem(self):
        """`ignore @types/node@*` must not also ignore the package named `node`.

        Callers with no pkg_type strip the ecosystem off the command, and a scope
        occupies the same position; only a leading segment that cannot be a scope
        may be stripped.
        """
        assert not Comments.is_ignore("node", "1.0.0", "@types/node", "*")
        assert Comments.is_ignore("@types/node", "1.0.0", "@types/node", "*")
        # The real ecosystem prefix is still stripped.
        assert Comments.is_ignore("node", "1.0.0", "npm/node", "*")

    def test_alerts_preserved_when_no_ignore_comments(self):
        """With --disable-ignore the caller skips remove_alerts entirely,
        which is equivalent to passing empty comments."""
        alert = _make_alert()
        result = Comments.remove_alerts({}, [alert])
        assert len(result) == 1
        assert result[0].pkg_name == "lodash"

    def test_ignore_all_suppresses_all_alerts(self):
        alert1 = _make_alert()
        alert2 = _make_alert(pkg_name="express", pkg_version="4.18.2", purl="pkg:npm/express@4.18.2")
        ignore_comment = _make_comment("SocketSecurity ignore-all")
        comments = Comments.check_for_socket_comments({ignore_comment.id: ignore_comment})
        result = Comments.remove_alerts(comments, [alert1, alert2])
        assert len(result) == 0


@pytest.mark.parametrize(
    "command",
    [
        "@SocketSecurity ignore npm/lodash@4.17.21",
        "@SocketSecurity ignore-all",
    ],
)
@pytest.mark.parametrize(
    "authorized, disable_ignore, expected_exit",
    [
        (True, False, 0),
        (True, True, 1),
        (False, False, 1),
        (False, True, 1),
    ],
)
def test_cli_existing_blocker_respects_ignore_authorization_and_flag(
    monkeypatch, command, authorized, disable_ignore, expected_exit
):
    """Exercise the SCM CLI path with real ignore filtering and exit-code handling."""
    argv = [
        "socketcli",
        "--api-token",
        "test",
        "--scm",
        "github",
        "--strict-blocking",
        "--repo",
        "repo",
        "--branch",
        "feature",
        "--pr-number",
        "42",
        "--files",
        '["package.json"]',
    ]
    if disable_ignore:
        argv.append("--disable-ignore")
    monkeypatch.setattr(sys, "argv", argv)
    for key, value in {
        "GH_API_TOKEN": "test",
        "GITHUB_EVENT_NAME": "pull_request",
        "EVENT_ACTION": "synchronize",
        "GITHUB_REPOSITORY": "acme/repo",
        "DEFAULT_BRANCH": "false",
    }.items():
        monkeypatch.setenv(key, value)

    alert = _make_alert()
    diff = Diff(id="scan", new_alerts=[], unchanged_alerts=[alert])
    diff.diff_url = "https://socket.dev/diff"
    raw_comments = {
        1: _make_comment(command),
        2: _make_comment("<!-- socket-security-comment-actions -->", comment_id=2),
    }
    monkeypatch.setattr(
        Github,
        "get_comments_for_pr",
        lambda self: Comments.check_for_socket_comments(
            raw_comments,
            is_authorized=lambda comment: authorized,
        ),
    )
    posted = Mock()
    monkeypatch.setattr(Github, "add_socket_comments", posted)
    monkeypatch.setattr(Github, "handle_ignore_reactions", Mock())
    sdk = MagicMock()
    sdk.org.get.return_value = {"organizations": {"org-id": {"slug": "acme"}}}
    monkeypatch.setattr(socketcli, "build_socket_sdk", Mock(return_value=sdk))
    client = Mock()
    monkeypatch.setattr(socketcli, "CliClient", Mock(return_value=client))
    monkeypatch.setattr(socketcli, "StreamingLogs", lambda **kwargs: nullcontext(Mock()))
    monkeypatch.setattr(socketcli, "apply_git_context", lambda config: (False, None))
    scan = Mock(return_value=diff)
    monkeypatch.setattr(socketcli.Core, "create_new_diff", scan)
    monkeypatch.setattr(socketcli.Core, "has_manifest_files", Mock(return_value=True))
    monkeypatch.setattr(socketcli.OutputHandler, "handle_output", Mock())

    with pytest.raises(SystemExit) as result:
        socketcli.cli()

    assert result.value.code == expected_exit
    scan.assert_called_once()
    posted.assert_called_once()
    security_body = posted.call_args.args[0]
    if expected_exit == 0:
        assert diff.unchanged_alerts == []
        assert "No dependency alerts to report" in security_body
        events = client.post_telemetry_events.call_args.args[1]
        assert [event["artifact_purl"] for event in events] == [alert.purl]
    else:
        assert diff.unchanged_alerts == [alert]
        assert "Existing alerts (1)" in security_body
        client.post_telemetry_events.assert_not_called()


# --- Comment output tests ---


@dataclass
class _FakeConfig:
    disable_ignore: bool = False
    scm: str = "github"


class TestSecurityCommentIgnoreInstructions:
    def _make_diff_with_alert(self) -> Diff:
        diff = Diff()
        diff.id = "test-scan-id"
        diff.diff_url = "https://socket.dev/test"
        diff.new_alerts = [_make_alert()]
        return diff

    def test_ignore_instructions_shown_by_default(self):
        diff = self._make_diff_with_alert()
        config = _FakeConfig(disable_ignore=False)
        comment = Messages.security_comment_template(diff, config)
        assert "@SocketSecurity ignore" in comment
        assert "Mark as acceptable risk" in comment

    def test_ignore_instruction_uses_ecosystem_qualified_package(self):
        diff = self._make_diff_with_alert()
        comment = Messages.security_comment_template(diff, _FakeConfig())

        assert "@SocketSecurity ignore npm/lodash@4.17.21" in comment

    def test_ignore_instructions_hidden_when_disabled(self):
        diff = self._make_diff_with_alert()
        config = _FakeConfig(disable_ignore=True)
        comment = Messages.security_comment_template(diff, config)
        assert "@SocketSecurity ignore" not in comment
        assert "Mark as acceptable risk" not in comment

    def test_ignore_instructions_shown_when_config_is_none(self):
        diff = self._make_diff_with_alert()
        comment = Messages.security_comment_template(diff, config=None)
        assert "@SocketSecurity ignore" in comment
