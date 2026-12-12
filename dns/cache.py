import time

from dns.message import ResourceRecord


class Cache:
    def __init__(self):
        self._entries = {}

    def put(self, name, qtype, records):
        if len(records) != 0:
            key = (name.lower(), qtype)
            now = time.monotonic()
            ttl = min(record.ttl for record in records)
            self._entries[key] = (now, now + ttl, list(records))

    def get(self, name, qtype):
        key = (name.lower(), qtype)
        entry = self._entries.get(key)
        if entry is None:
            return None

        stored_at, expires_at, records = entry
        now = time.monotonic()
        if now >= expires_at:
            del self._entries[key]
            return None

        elapsed = now - stored_at
        return [
            ResourceRecord(
                record.name,
                record.rtype,
                record.rclass,
                int(record.ttl - elapsed),
                record.rdata,
            )
            for record in records
        ]
        