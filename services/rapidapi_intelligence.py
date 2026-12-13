"""Read one public IP reputation observation from JFreaks through RapidAPI."""

import json
from ipaddress import ip_address

from services.ip_threat import normalize_ip
from services.source_http import AcquisitionError, fetch_source


HOST = "ip-geolocation3.p.rapidapi.com"
SOURCE_URL = f"https://{HOST}/ipgeo"
PROVIDER = "JFreaks via RapidAPI"
FLAGS = {
    "is_known_attacker": "known attacker",
    "is_tor": "Tor exit node",
    "is_proxy": "proxy",
    "is_anonymous": "anonymous network",
}


def acquire_ip(value, api_key):
    ip = normalize_ip(value)
    address = ip_address(ip)
    if address.is_multicast or address.is_reserved or "%" in ip:
        raise ValueError("Enter an unscoped public unicast IP address.")
    if not api_key or not api_key.strip():
        raise AcquisitionError("Set RAPIDAPI_KEY for a RapidAPI app subscribed to JFreaks IP Geolocation with security access.")
    try:
        body = fetch_source(
            SOURCE_URL, headers={"X-RapidAPI-Key": api_key.strip(), "X-RapidAPI-Host": HOST},
            params={"ip": ip, "include": "security"}, media_type="application/json", max_bytes=64 * 1024,
        )
    except AcquisitionError as error:
        if "denied access" in str(error):
            raise AcquisitionError(f"{error} Check the RapidAPI app key and subscription access to include=security.") from None
        raise
    try:
        payload = json.loads(body)
        if not isinstance(payload, dict) or normalize_ip(payload.get("ip")) != ip:
            raise ValueError()
        security = payload.get("security")
        if not isinstance(security, dict):
            raise AcquisitionError("RapidAPI response lacked security data. Verify plan access to include=security.")
        score = security.get("threat_score")
        if type(score) not in (int, float) or not 0 <= score <= 100:
            raise ValueError()
        if any(type(security.get(flag)) is not bool for flag in FLAGS):
            raise ValueError()
    except (ValueError, UnicodeError, RecursionError):
        raise AcquisitionError("RapidAPI returned an invalid IP security response.") from None

    signals = [label for flag, label in FLAGS.items() if security[flag]]
    if not score and not signals:
        return []
    description = f"JFreaks reported a threat score of {score} for public IP {ip}."
    if signals:
        description += " Provider flags: " + ", ".join(signals) + "."
    description += " These are provider reputation signals; network classification alone does not establish malicious activity."
    return [{
        "name": f"IP reputation for {ip}",
        "category": "IP Reputation",
        "description": description,
        "source_provider": PROVIDER,
        "source_url": SOURCE_URL,
        "source_external_id": "ip:" + ip,
    }]
