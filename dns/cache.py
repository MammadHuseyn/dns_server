import time, threading

from dns.constants import Rcode
from dns.message import ResourceRecord


class Cache:
    def __init__(self):
        self._entries = {}
        self._referrals = {}
        self._lock = threading.Lock()

    def put(self, name, qtype, records):
        with self._lock:
            if len(records) != 0:
                key = (name.lower(), qtype)
                now = time.monotonic()
                ttl = min(record.ttl for record in records)
                self._entries[key] = (
                    now,
                    now + ttl,
                    Rcode.NOERROR,
                    list(records),
                    None,
                )

    def get(self, name, qtype):
        key = (name.lower(), qtype)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None

            stored_at, expires_at, rcode, records, soa = entry
            now = time.monotonic()
            if now >= expires_at:
                del self._entries[key]
                return None

        elapsed = now - stored_at
        cached_records = [
            ResourceRecord(
                record.name,
                record.rtype,
                record.rclass,
                int(record.ttl - elapsed),
                record.rdata,
            )
            for record in records
        ]
        if soa is not None:
            soa_ttl = min(soa.ttl, soa.rdata.minimum)
            soa = ResourceRecord(
                soa.name,
                soa.rtype,
                soa.rclass,
                int(soa_ttl - elapsed),
                soa.rdata,
            )
        return rcode, cached_records, soa

    def put_negative(self, name, qtype, rcode, soa=None):
        with self._lock:
            if soa is None:
                return

            key = (name.lower(), qtype)
            now = time.monotonic()
            ttl = min(soa.ttl, soa.rdata.minimum)
            self._entries[key] = (now, now + ttl, rcode, [], soa)


    def put_referral(self, zone, servers, ttl):
        key = zone.lower()
        with self._lock:
            expires_at = time.monotonic() + ttl
            self._referrals[key] = (expires_at, list(servers))

    def get_referral(self, zone):
        key = zone.lower()
        with self._lock:
            entry = self._referrals.get(key)
            if entry is None:
                return None

            expires_at, servers = entry
            if time.monotonic() >= expires_at:
                del self._referrals[key]
                return None

            return list(servers)