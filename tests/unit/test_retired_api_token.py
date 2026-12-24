import hashlib

import pytest

from socketsecurity import retired_api_token, socketcli
from socketsecurity.config import (
    API_TOKEN_ENVIRONMENT_VARIABLES,
    CliConfig,
    select_api_token,
)
from socketsecurity.core.cli_client import CliClient
from socketsecurity.core.socket_config import SocketConfig
from socketsecurity.core.tools.reachability import ReachabilityAnalyzer
from socketsecurity.retired_api_token import (
    RETIRED_KEY_MESSAGE,
    _matches_retired_digest,
    _reject_retired_api_token,
)


def test_retired_api_token_rejection_redacts_token_and_digest():
    token = "synthetic-retired-token"
    digest = hashlib.sha256(token.encode()).hexdigest()

    with pytest.raises(ValueError) as exc_info:
        _reject_retired_api_token(token, digest)

    assert str(exc_info.value) == RETIRED_KEY_MESSAGE
    assert token not in str(exc_info.value)
    assert digest not in str(exc_info.value)
    assert _matches_retired_digest(f" {token} ", digest)


def test_cli_config_preserves_token_environment_precedence(monkeypatch):
    for name in API_TOKEN_ENVIRONMENT_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(API_TOKEN_ENVIRONMENT_VARIABLES[0], "first-env-token")
    monkeypatch.setenv(API_TOKEN_ENVIRONMENT_VARIABLES[1], "second-env-token")

    config = CliConfig.from_args(["--api-token", "argument-token"])

    assert config.api_token == "first-env-token"


def test_cli_config_uses_argument_when_token_environment_is_empty(monkeypatch):
    for name in API_TOKEN_ENVIRONMENT_VARIABLES:
        monkeypatch.delenv(name, raising=False)

    config = CliConfig.from_args(["--api-token", "argument-token"])

    assert config.api_token == "argument-token"


def test_cli_http_and_reachability_construction_accept_safe_token_without_network():
    token = "synthetic-safe-token"
    config = SocketConfig(api_key=token)
    client = CliClient(config)
    analyzer = ReachabilityAnalyzer(client)

    assert client.config.api_key == token
    assert analyzer.client.config.api_key == token


@pytest.mark.parametrize("token", [None, "different-token"])
def test_nonretired_api_token_is_accepted(token):
    digest = hashlib.sha256(b"synthetic-retired-token").hexdigest()
    _reject_retired_api_token(token, digest)


@pytest.mark.parametrize("name", API_TOKEN_ENVIRONMENT_VARIABLES)
def test_each_cli_environment_source_is_supported(name):
    assert select_api_token({name: "selected-token"}, "argument-token") == "selected-token"


@pytest.fixture
def retired_token(monkeypatch):
    token = "synthetic-retired-token"
    monkeypatch.setattr(retired_api_token, "RETIRED_KEY_FINGERPRINT", hashlib.sha256(token.encode()).hexdigest())
    return token


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ([], 3),
        (["--exit-code-on-api-error", "7"], 7),
        (["--disable-blocking", "--exit-code-on-api-error", "7"], 0),
    ],
)
def test_cli_honors_exit_policy_before_contacting_socket(monkeypatch, mocker, retired_token, flags, expected):
    monkeypatch.setenv(API_TOKEN_ENVIRONMENT_VARIABLES[0], retired_token)
    monkeypatch.setattr("sys.argv", ["socketcli", *flags])
    parse = mocker.spy(CliConfig, "from_args")
    sdk = mocker.patch.object(socketcli, "socketdev")
    emit = mocker.patch.object(socketcli, "_emit_infrastructure_error")
    with pytest.raises(SystemExit) as error:
        socketcli.cli()
    assert error.value.code == expected
    parse.assert_called_once()
    sdk.assert_not_called()
    emit.assert_called_once_with(RETIRED_KEY_MESSAGE, include_traceback=False)


def test_retired_token_never_reaches_transports(retired_token):
    with pytest.raises(ValueError, match=RETIRED_KEY_MESSAGE):
        SocketConfig(api_key=retired_token)
    config = SocketConfig(api_key="synthetic-safe-token")
    analyzer = ReachabilityAnalyzer(CliClient(config))
    config.api_key = retired_token
    with pytest.raises(ValueError, match=RETIRED_KEY_MESSAGE):
        CliClient(config)
    with pytest.raises(ValueError, match=RETIRED_KEY_MESSAGE):
        analyzer.run_reachability_analysis("org", ".", "hash")
