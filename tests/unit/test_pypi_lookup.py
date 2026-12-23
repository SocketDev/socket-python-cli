import http.client
from email.message import Message
from email.utils import formatdate
from importlib import import_module
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

import pytest


@pytest.fixture
def pypi_lookup(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2]))
    return import_module("scripts.ci.pypi_lookup")


@pytest.fixture
def pypi_request(monkeypatch, pypi_lookup):
    request = Mock()
    sleep = Mock()
    monkeypatch.setattr(pypi_lookup.urllib.request, "urlopen", request)
    monkeypatch.setattr(pypi_lookup.time, "sleep", sleep)
    return request, sleep


def http_error(status, retry_after=None):
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return HTTPError("https://pypi.org", status, "test error", headers, BytesIO())


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(lambda: URLError("connection reset"), id="connection"),
        pytest.param(TimeoutError, id="timeout"),
        pytest.param(lambda: http.client.IncompleteRead(b"{"), id="incomplete-read"),
        pytest.param(lambda: BytesIO(b'{"releases":'), id="truncated-json"),
        pytest.param(lambda: BytesIO(b'{"releases":null}'), id="invalid-releases"),
        pytest.param(lambda: http_error(429), id="rate-limit"),
        pytest.param(lambda: http_error(503), id="service-unavailable"),
    ],
)
def test_pypi_lookup_recovers_after_retry(pypi_lookup, pypi_request, failure):
    request, sleep = pypi_request
    request.side_effect = [failure(), BytesIO(b'{"releases":{"2.16.0":[]}}')]

    assert pypi_lookup.fetch_pypi_releases() == {"2.16.0": []}
    assert request.call_count == 2
    request.assert_called_with(pypi_lookup.PYPI_URL, timeout=15)
    sleep.assert_called_once_with(2)


def test_pypi_lookup_reports_exhausted_retries(pypi_lookup, pypi_request):
    request, sleep = pypi_request
    request.side_effect = TimeoutError("read timed out")

    with pytest.raises(pypi_lookup.PyPILookupError, match="after 4 attempts"):
        pypi_lookup.fetch_pypi_releases()

    assert request.call_count == 4
    assert [call.args[0] for call in sleep.call_args_list] == [2, 4, 8]


def test_pypi_lookup_does_not_retry_permanent_http_error(pypi_lookup, pypi_request):
    request, sleep = pypi_request
    request.side_effect = http_error(404)

    with pytest.raises(pypi_lookup.PyPILookupError, match="HTTP 404"):
        pypi_lookup.fetch_pypi_releases()

    assert request.call_count == 1
    sleep.assert_not_called()


@pytest.mark.parametrize(
    ("status", "header", "delay"),
    [
        (429, "30", 30),
        (503, formatdate(1_030, usegmt=True), 30),
        (429, "invalid", 2),
        (429, "1", 2),
    ],
)
def test_pypi_lookup_honors_retry_after(
    pypi_lookup, pypi_request, monkeypatch, status, header, delay
):
    request, sleep = pypi_request
    monkeypatch.setattr(pypi_lookup.time, "time", lambda: 1_000)
    request.side_effect = [http_error(status, header), BytesIO(b'{"releases":{}}')]

    assert pypi_lookup.fetch_pypi_releases() == {}
    sleep.assert_called_once_with(delay)


def test_pypi_lookup_stops_when_retry_after_exceeds_limit(pypi_lookup, pypi_request):
    request, sleep = pypi_request
    request.side_effect = http_error(429, "120")

    with pytest.raises(pypi_lookup.PyPILookupError, match="longer than 60 seconds"):
        pypi_lookup.fetch_pypi_releases()

    assert request.call_count == 1
    sleep.assert_not_called()
