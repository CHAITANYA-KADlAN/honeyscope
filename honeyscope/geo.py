"""Offline-first IP enrichment. No attacker IP ever leaves your machine.
Download free DB-IP Lite or GeoLite2 .mmdb files and set HONEYSCOPE_GEOIP_ASN_DB / HONEYSCOPE_GEOIP_COUNTRY_DB."""
from __future__ import annotations

import ipaddress
import os


class GeoResolver:
    def __init__(self, asn_db: str | None = None, country_db: str | None = None):
        self._asn = self._country = None
        asn_db = asn_db or os.getenv("HONEYSCOPE_GEOIP_ASN_DB")
        country_db = country_db or os.getenv("HONEYSCOPE_GEOIP_COUNTRY_DB")
        try:
            import maxminddb
        except ImportError:
            return
        if asn_db and os.path.exists(asn_db):
            self._asn = maxminddb.open_database(asn_db)
        if country_db and os.path.exists(country_db):
            self._country = maxminddb.open_database(country_db)

    @property
    def enabled(self) -> bool:
        return bool(self._asn or self._country)

    def lookup(self, ip: str) -> tuple:
        """Returns (asn, organization, country_code)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return 0, "Invalid IP", "XX"
        if not addr.is_global:
            return 0, "Private / reserved", "ZZ"
        asn, org, cc = 0, "Unknown (no GeoIP database)", "XX"
        if self._asn:
            r = self._asn.get(ip) or {}
            asn = int(r.get("autonomous_system_number") or 0)
            org = r.get("autonomous_system_organization") or "Unknown"
        if self._country:
            cc = ((self._country.get(ip) or {}).get("country") or {}).get("iso_code") or "XX"
        return asn, org, cc
