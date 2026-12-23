"""Tests for credential redaction in log output.

Log output can be retained by CI and forwarded elsewhere, so credentials must
not reach it.
"""

import dataclasses
import json
import logging

import pytest

from socketsecurity import socketcli
from socketsecurity.config import CliConfig
from socketsecurity.core.classes import Diff
from socketsecurity.output import OutputHandler
from socketsecurity.redaction import REDACTED, is_sensitive_name, redact_mapping, redact_url

TOKEN = "sk-not-a-real-token-abc123"
# Ignore credentials loaded from a developer's environment or .env file.
_TOKEN_ENV_VARS = (
    "SOCKET_SECURITY_API_KEY",
    "SOCKET_SECURITY_API_TOKEN",
    "SOCKET_API_KEY",
    "SOCKET_API_TOKEN",
)


@pytest.fixture(autouse=True)
def _clear_token_env(monkeypatch):
    for name in _TOKEN_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


WEBHOOK = "https://hooks.slack.com/services/T00000/B00000/XXXXXXXXsecretXXXXXXXX"


@pytest.mark.parametrize(
    "name",
    [
        "api_token",
        "API_TOKEN",
        "github_token",
        "slack_webhook",
        "client_secret",
        "password",
        "auth_header",
        "api_key",
        "authorization",
        "ignore_authorization_token",
    ],
)
def test_credential_field_names_are_recognized(name):
    assert is_sensitive_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "repo",
        "branch",
        "commit_sha",
        "target_path",
        "scm",
        "enable_debug",
        "ignore_authorization",
        "IGNORE_AUTHORIZATION",
    ],
)
def test_ordinary_field_names_are_not_recognized(name):
    assert not is_sensitive_name(name)


def test_webhook_url_keeps_the_host_and_drops_the_secret_path():
    redacted = redact_url(WEBHOOK)
    assert redacted == "https://hooks.slack.com/***redacted***"
    assert "secret" not in redacted


def test_redact_url_strips_userinfo():
    assert redact_url("https://user:hunter2@example.com:8443/path?q=1") == "https://example.com:8443/***redacted***"
    assert "hunter2" not in redact_url("https://user:hunter2@example.com/x")


@pytest.mark.parametrize(
    "value",
    [
        "https://[broken/path",
        "https://example.com:bad-port/secret",
        "hooks.slack.com/services/secret",
        "//hooks.slack.com/services/secret",
        "https:/services/secret",
        "/services/secret",
        "not-a-url",
        [WEBHOOK],
        {"url": WEBHOOK},
    ],
)
def test_malformed_urls_are_masked(value):
    assert redact_url(value) == REDACTED
    assert redact_mapping({"webhook_url": value})["webhook_url"] == REDACTED


def test_ipv6_url_keeps_a_valid_host():
    assert redact_url("https://[::1]:8443/secret") == "https://[::1]:8443/***redacted***"


@pytest.mark.parametrize("value", ["Not configured", "", None])
def test_unset_urls_and_known_placeholder_stay_readable(value):
    assert redact_url(value) == value


def test_redact_mapping_masks_secrets_and_keeps_everything_else():
    out = redact_mapping({"api_token": TOKEN, "slack_webhook": WEBHOOK, "repo": "acme/widgets", "enable_debug": True})
    assert out["api_token"] == REDACTED
    assert out["slack_webhook"] == "https://hooks.slack.com/***redacted***"
    assert out["repo"] == "acme/widgets"
    assert out["enable_debug"] is True


def test_nested_plugin_settings_are_redacted_without_mutating_the_config():
    data = {"plugins": [{"config": {"token": TOKEN, "url": WEBHOOK, "channel": "alerts"}}]}
    redacted = redact_mapping(data)
    plugin = redacted["plugins"][0]["config"]
    assert plugin["token"] == REDACTED
    assert plugin["url"] == "https://hooks.slack.com/***redacted***"
    assert plugin["channel"] == "alerts"
    assert data["plugins"][0]["config"]["token"] == TOKEN


@pytest.mark.parametrize("empty", ["", None])
def test_unset_secrets_are_left_alone(empty):
    """ "No token configured" is useful debugging information, not a secret."""
    assert redact_mapping({"api_token": empty})["api_token"] == empty


def test_config_to_dict_is_still_a_faithful_serializer():
    config = CliConfig.from_args(["--api-token", TOKEN, "--repo", "widgets"])
    assert config.to_dict()["api_token"] == TOKEN


def test_config_to_debug_dict_masks_the_api_token():
    config = CliConfig.from_args(["--api-token", TOKEN, "--repo", "widgets"])
    assert "api_token" not in config.to_debug_dict()
    assert TOKEN not in str(config.to_debug_dict())


@pytest.mark.parametrize("policy", ["enforce", "strict", "off"])
def test_ignore_authorization_policy_remains_visible_in_config_debug_output(policy):
    config = CliConfig.from_args(["--api-token", TOKEN, "--repo", "widgets", "--ignore-authorization", policy])
    view = config.to_debug_dict()
    assert view["ignore_authorization"] == policy
    assert "api_token" not in view
    assert redact_mapping({"authorization": f"Bearer {TOKEN}"})["authorization"] == REDACTED


def test_every_credential_field_on_cliconfig_is_redacted():
    """All credential-named config fields must be masked by the logging view."""
    config = CliConfig.from_args(["--api-token", TOKEN, "--repo", "widgets"])
    sentinels = {}
    for field in dataclasses.fields(CliConfig):
        if is_sensitive_name(field.name):
            sentinel = f"SENTINEL-{field.name}-value"
            setattr(config, field.name, sentinel)
            sentinels[field.name] = sentinel

    assert sentinels, "expected CliConfig to declare at least one credential field"
    rendered = str(config.to_debug_dict())
    for name, sentinel in sentinels.items():
        assert sentinel not in rendered, f"{name} leaked into the redacted config"


def test_the_config_debug_line_does_not_emit_the_token(caplog):
    """The configuration debug view must mask credentials."""
    config = CliConfig.from_args(["--api-token", TOKEN, "--repo", "widgets"])
    log = logging.getLogger("socketcli")
    with caplog.at_level(logging.DEBUG, logger="socketcli"):
        log.debug(f"config: {config.to_debug_dict()}")
    assert TOKEN not in caplog.text
    assert "api_token" not in caplog.text


@pytest.mark.parametrize("enable_debug", [False, True])
def test_main_config_logging_honors_debug_flag_and_masks_credentials(monkeypatch, mocker, caplog, enable_debug):
    args = ["--api-token", TOKEN, "--ignore-authorization", "strict"]
    if enable_debug:
        args.append("--enable-debug")
    config = CliConfig.from_args(args)
    config.committers = ["PRIVATE_COMMITTER@example.test"]
    config.commit_message = "PRIVATE_COMMIT_MESSAGE"
    config.target_path = "/PRIVATE_LOCAL_PATH"
    config.repo = "PRIVATE_REPOSITORY"
    mocker.patch.object(socketcli, "build_socket_sdk", side_effect=RuntimeError("stop before SDK setup"))
    with caplog.at_level(logging.DEBUG):
        monkeypatch.setattr(socketcli.log, "level", logging.INFO)
        monkeypatch.setattr(logging.getLogger("socketdev"), "level", logging.INFO)
        with pytest.raises(RuntimeError, match="stop before SDK setup"):
            socketcli.main_code(config)
    config_lines = [message for message in caplog.messages if message.startswith("config: ")]
    assert len(config_lines) == int(enable_debug)
    if enable_debug:
        assert "'ignore_authorization': 'strict'" in config_lines[0]
        assert "api_token" not in config_lines[0]
    assert TOKEN not in caplog.text
    assert "PRIVATE_" not in caplog.text


@pytest.mark.parametrize(
    ("urls", "expected_url"),
    [
        (WEBHOOK, f"https://hooks.slack.com/{REDACTED}"),
        ([WEBHOOK, "https://hooks.slack.com/services/another-secret"], REDACTED),
        ([{"url": WEBHOOK, "name": "alerts"}], REDACTED),
        ([], "Not configured"),
        (None, "Not configured"),
        ("", "Not configured"),
    ],
)
def test_slack_debug_output_masks_environment_config_and_webhook(monkeypatch, mocker, caplog, urls, expected_url):
    monkeypatch.setenv("SOCKET_SLACK_CONFIG_JSON", json.dumps({"url": urls, "token": TOKEN}))
    config = CliConfig.from_args(["--api-token", TOKEN, "--repo", "widgets", "--enable-debug"])
    handler = OutputHandler(config, sdk=mocker.Mock())
    mocker.patch.object(handler, "output_console_comments")
    with caplog.at_level(logging.DEBUG, logger="socketcli"):
        handler.handle_output(Diff(id="scan", diff_url="https://socket.dev/report"))
    assert TOKEN not in caplog.text
    assert "XXXXXXXXsecretXXXXXXXX" not in caplog.text
    assert "another-secret" not in caplog.text
    assert "SOCKET_SLACK_CONFIG_JSON environment variable: Set" in caplog.text
    assert f"Slack Webhook URL: {expected_url}" in caplog.text
    assert config.slack_plugin.config["url"] == urls


@dataclasses.dataclass
class ExtendedCliConfig(CliConfig):
    future_setting: str = "SENSITIVE_FUTURE_SETTING"


def test_startup_debug_view_omits_repository_metadata_paths_and_future_settings():
    config = ExtendedCliConfig(
        api_token=TOKEN,
        repo="PRIVATE_REPOSITORY",
        committers=["PERSONAL_EMAIL@example.test"],
        commit_message="PRIVATE_COMMIT_MESSAGE",
        target_path="/PRIVATE_LOCAL_PATH",
        files=["PRIVATE_MANIFEST_PATH"],
        config_file="PRIVATE_CONFIG_PATH",
    )
    config.slack_plugin.config = {"custom_setting": "PRIVATE_PLUGIN_SETTING"}
    config.workspace_name = "PRIVATE_WORKSPACE"
    view = config.to_debug_dict()
    assert view["enable_debug"] is False
    assert view["ignore_authorization"] == "enforce"
    assert view["exit_code_on_api_error"] == 3
    rendered = str(view)
    for value in (
        TOKEN,
        "PRIVATE_REPOSITORY",
        "PERSONAL_EMAIL",
        "PRIVATE_COMMIT_MESSAGE",
        "PRIVATE_LOCAL_PATH",
        "PRIVATE_MANIFEST_PATH",
        "PRIVATE_CONFIG_PATH",
        "PRIVATE_PLUGIN_SETTING",
        "PRIVATE_WORKSPACE",
        "SENSITIVE_FUTURE_SETTING",
    ):
        assert value not in rendered
    assert config.to_dict()["commit_message"] == "PRIVATE_COMMIT_MESSAGE"
