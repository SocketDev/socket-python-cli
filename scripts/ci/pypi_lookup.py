import http.client
import json
import time
import urllib.error
import urllib.request
from datetime import UTC
from email.utils import parsedate_to_datetime

PYPI_URL = "https://pypi.org/pypi/socketsecurity/json"
ATTEMPTS = 4
MAX_RETRY_WAIT = 60


class PyPILookupError(Exception):
    pass


def retry_after_seconds(value: str | None) -> float:
    if not value:
        return 0
    value = value.strip()
    try:
        if value.isascii() and value.isdecimal():
            return float(value)
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=UTC)
        return max(0, date.timestamp() - time.time())
    except (ValueError, OverflowError):
        return 0


def fetch_pypi_releases() -> dict:
    for attempt in range(1, ATTEMPTS + 1):
        retry_after = 0
        try:
            with urllib.request.urlopen(PYPI_URL, timeout=15) as response:
                data = json.load(response)
            if not isinstance(data, dict) or not isinstance(data.get("releases"), dict):
                raise ValueError("Expected a PyPI response with a releases object")
            return data["releases"]
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code != 429 and not 500 <= exc.code < 600:
                raise PyPILookupError(f"PyPI returned HTTP {exc.code} for {PYPI_URL}.") from exc
            error = exc
            if exc.headers is not None:
                retry_after = retry_after_seconds(exc.headers.get("Retry-After"))
        except (OSError, http.client.HTTPException, ValueError) as exc:
            error = exc

        if attempt == ATTEMPTS:
            raise PyPILookupError(
                f"Could not read releases from PyPI ({PYPI_URL}) after {attempt} attempts. "
                f"Last error: {error!r}. Rerun the check once PyPI is available."
            ) from error

        delay = max(2**attempt, retry_after)
        if delay > MAX_RETRY_WAIT:
            raise PyPILookupError(
                f"PyPI requested a retry delay longer than {MAX_RETRY_WAIT} seconds "
                f"after {error!r}. Rerun the check once PyPI is available."
            ) from error

        print(  # noqa: T201  # CI retry diagnostics belong in the job log
            f"⚠️ PyPI request failed (attempt {attempt}/{ATTEMPTS}): {error!r}. Retrying in {delay:g}s.",
            flush=True,
        )
        time.sleep(delay)
    raise PyPILookupError("No PyPI lookup attempts configured")
