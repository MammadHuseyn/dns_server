import random

from dns.encoder import build_query, encode_message
from dns.transport import send_query, check_response
from dns.decoder import decode_message
from dns.constants import RecordType, Rcode
from dns.root_hints import ROOT_SERVERS
from dns.cache import Cache

CACHE = Cache()

class NameNotFoundError(Exception):
    def __init__(self, name, soa=None):
        super().__init__(name)
        self.name = name
        self.soa = soa

def query_server(name, qtype, server):
    query = encode_message(build_query(name=name, qtype=qtype, recursion_desired=False))
    response = send_query(query, server, timeout=2.0)
    check_response(query, response)
    return decode_message(response)


def find_answers(message, name, qtype):
    answers = []

    for record in message.answers:
        if record.rtype == qtype and record.name.lower() == name.lower():
            answers.append(record)

    return answers

def find_cname(message, name):
    for record in message.answers:
        if record.rtype == RecordType.CNAME and name.lower() == record.name.lower():
            return record
    return None

def find_ns_names(message):
    ns_names = set()
    for record in message.authorities:
        if record.rtype == RecordType.NS:
            ns_names.add(record.rdata.lower())
    return ns_names

def find_soa(message):
    for record in message.authorities:
        if record.rtype == RecordType.SOA:
            return record
    return None

def find_zone(message):
    for record in message.authorities:
        if record.rtype == RecordType.NS:
            return record.name.lower().rstrip(".")
    return None


def _cache_referral(message, name, servers):
    zone = find_zone(message)
    if zone is None or not servers:
        return

    normalized_name = name.lower().rstrip(".")
    if normalized_name != zone and not normalized_name.endswith("." + zone):
        return

    ttl = min(
        record.ttl
        for record in message.authorities
        if record.rtype == RecordType.NS
    )
    CACHE.put_referral(zone, servers, ttl)


def closest_servers(name):
    normalized_name = name.lower().rstrip(".")
    labels = normalized_name.split(".") if normalized_name else []
    for i in range(len(labels)):
        zone = ".".join(labels[i:])
        servers = CACHE.get_referral(zone)
        if servers is not None:
            return zone, servers
    return ".", ROOT_SERVERS


def find_next_servers(message):
    servers = []
    ns_names = find_ns_names(message)
    for record in message.additionals:
        if record.name.lower() in ns_names and record.rtype == RecordType.A:
            servers.append(record.rdata)

    return servers


def query_servers(name, qtype, servers, depth, verbose = False):
    servers = list(servers)
    random.shuffle(servers)

    for server in servers:
        if verbose:
            print(f'{"  " * depth}Querying {server} for {name}')
        try:
            message = query_server(name, qtype, server)
        except (OSError, ValueError) as exc:
            if verbose:
                print(f'  {"  " * depth}Server {server} failed: {exc}')
            continue
        if message.header.rcode in (Rcode.SERVERFAIL, Rcode.REFUSED):
            try:
                rcode_name = Rcode(message.header.rcode).name
            except ValueError:
                rcode_name = f"RCODE{message.header.rcode}"
            if verbose:
                print(f'{"  " * depth}Server {server} returned {rcode_name}')
            continue

        return message
    raise RuntimeError('all servers failed')

def resolve(name, qtype=RecordType.A, depth=0, verbose=False):
    hit = CACHE.get(name, qtype)
    if hit is not None:
        rcode, records, soa = hit
        if rcode == Rcode.NAMEERROR:
            if verbose:
                print(f'{"  " * depth}cache hit: NXDOMAIN')
            raise NameNotFoundError(name, soa)
        if verbose:
            print(f'{"  " * depth}cache hit')
        return records

    try:
        records, soa = _resolve_from_root(name, qtype, depth, verbose)
    except NameNotFoundError as exc:
        CACHE.put_negative(name, qtype, Rcode.NAMEERROR, exc.soa)
        raise

    if records:
        CACHE.put(name, qtype, records)
    else:
        CACHE.put_negative(name, qtype, Rcode.NOERROR, soa)
    return records



def _resolve_from_root(name, qtype=RecordType.A, depth=0, verbose = False):
    if depth>5:
        raise RuntimeError('depth is more than 5')
    _, servers = closest_servers(name)
    for _ in range(20):
                
        message = query_servers(name, qtype, servers, depth, verbose)

        if message.header.rcode == Rcode.NAMEERROR:
            raise NameNotFoundError(name, find_soa(message))

        answers = find_answers(message, name, qtype)
        if answers:
            return answers, None

        cname_record = find_cname(message, name)
        if cname_record:
            target = cname_record.rdata
            if verbose:
                print(f'{"  " * depth}→ CNAME {target}')
            rest = resolve(target, qtype, depth=depth+1, verbose=verbose)
            return [cname_record] + rest, None

        if message.header.aa:
            return [], find_soa(message)

        next_servers = find_next_servers(message)
        if next_servers:
            _cache_referral(message, name, next_servers)
            servers = next_servers
            continue

        ns_names = find_ns_names(message)
        if not ns_names:
            raise RuntimeError("contains no nameserver names")

        servers = []
        for ns_name in ns_names:
            try:
                records = resolve(ns_name, qtype=RecordType.A, depth=depth+1, verbose=verbose)
                servers = [
                    record.rdata
                    for record in records
                    if record.rtype == RecordType.A
                ]
            except (NameNotFoundError, RuntimeError, TimeoutError, ValueError) as exc:
                if verbose:
                    print(f'{"  " * depth}Could not resolve nameserver {ns_name}: {exc}')
                continue
            if servers:
                break

        if not servers:
            raise RuntimeError('could not resolve any nameserver addresses')
        _cache_referral(message, name, servers)

    raise RuntimeError('too many referrals')
