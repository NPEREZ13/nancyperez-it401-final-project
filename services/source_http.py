"""Bounded downloads from the fixed URLs declared by acquisition providers."""

from email.utils import parsedate_to_datetime
from time import monotonic

import requests


class AcquisitionError(Exception):
    """An operator-facing acquisition failure without request secrets."""


def fetch_source(url, *, headers, media_type, max_bytes, params=None):
    deadline = monotonic() + 20
    try:
        with requests.get(url, headers={"Accept": media_type, **headers}, params=params,
                          timeout=(4, 8), stream=True, allow_redirects=False) as response:
            if response.status_code == 429:
                retry_after = response.headers.get("Retry-After", "").strip()
                wait = "Wait before retrying."
                if retry_after.isascii() and retry_after.isdecimal() and len(retry_after) <= 10:
                    wait = f"Retry after {retry_after} seconds."
                else:
                    try:
                        wait = f"Retry after {parsedate_to_datetime(retry_after).isoformat()}."
                    except (ValueError, TypeError, OverflowError):
                        pass
                raise AcquisitionError(f"Source rate limit reached (HTTP 429). {wait}")
            if response.status_code in (401, 403):
                raise AcquisitionError(f"Source denied access (HTTP {response.status_code}). Check source authorization.")
            if response.status_code != 200:
                raise AcquisitionError(f"Source unavailable (HTTP {response.status_code}).")
            if response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != media_type:
                raise AcquisitionError("Source returned an unexpected content type.")
            body = bytearray()
            for chunk in response.iter_content(chunk_size=16384):
                if monotonic() >= deadline or len(body) + len(chunk) > max_bytes:
                    raise AcquisitionError("Source response exceeded the download time or size limit.")
                body.extend(chunk)
            return bytes(body)
    except requests.Timeout:
        raise AcquisitionError("Source request timed out.") from None
    except requests.RequestException:
        raise AcquisitionError("Source network request failed.") from None
