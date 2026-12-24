import hashlib
import hmac

RETIRED_KEY_FINGERPRINT = "9cab58b24140ee12c08e265729d246f9200f8ef9b1d884f90c06c4e6b69adf18"
RETIRED_KEY_MESSAGE = "This API token no longer works. Create a new one in Socket and update your settings."


# Fingerprint identifies a retired credential; it is not a password verifier.
def _matches_retired_digest(token: str | None, digest: str) -> bool:
    if token is None:
        return False
    token_digest = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
    return hmac.compare_digest(token_digest, digest)


def _reject_retired_api_token(token: str | None, digest: str) -> None:
    if _matches_retired_digest(token, digest):
        raise ValueError(RETIRED_KEY_MESSAGE)


def reject_retired_api_token(token: str | None) -> None:
    _reject_retired_api_token(token, RETIRED_KEY_FINGERPRINT)
