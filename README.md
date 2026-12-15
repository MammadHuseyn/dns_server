# dns_server

A recursive, caching DNS server in Python, written from scratch with only the standard library.

It started as the [Coding Challenges DNS resolver](https://codingchallenges.fyi/challenges/challenge-dns-resolver) and was then extended into a server that other programs can query.

## What it does

- Builds DNS queries and reads responses in the binary wire format from RFC 1035, including compressed names.
- Resolves a name on its own, starting at a root server and following referrals, CNAME chains and nameservers that come without glue records.
- Tries the next server when one times out or returns SERVFAIL/REFUSED.
- Listens on UDP and answers queries from other programs, one thread per query.
- Caches answers, "does not exist" results (NXDOMAIN and NODATA) and referrals for as long as their TTLs allow.

## Requirements

Python 3. No packages to install.

## Usage

Run everything from the project root.

Ask a server directly and print its response:

```
py dig.py dns.google.com
py dig.py dns.google.com --server 198.41.0.4 --no-recurse
```

Resolve a name from the root servers, printing each step:

```
py dig.py www.github.com -r -v
```

Start the server (listens on 127.0.0.1:5300):

```
py -u -m dns.server
```

Then query it from another terminal:

```
py dig.py github.com --server 127.0.0.1 --port 5300
```

or with nslookup in interactive mode:

```
nslookup
> set port=5300
> set timeout=10
> server 127.0.0.1
> github.com
```

The first lookup of a name walks the tree from the root. Asking again within the TTL is answered from the cache.

## dig.py options

| Option | Meaning |
| --- | --- |
| `domain` | name to look up |
| `-s`, `--server` | server to ask (default 8.8.8.8) |
| `-p`, `--port` | port to send to (default 53) |
| `--no-recurse` | send the query with RD = 0 |
| `-r` | resolve from the root instead of asking one server |
| `-v` | print each server asked |

## Layout

```
dig.py              command-line client
dns/
  constants.py      record types, flag masks, limits
  message.py        Header, Question, ResourceRecord, SOA, Message
  encoder.py        objects -> bytes
  decoder.py        bytes -> objects
  transport.py      send a query over UDP and check the reply
  root_hints.py     IPs of the 13 root servers
  resolver.py       iterative resolution from the root
  cache.py          TTL cache for answers, negative answers and referrals
  server.py         UDP server
```

## References

- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035): message format and name compression
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308): caching negative answers
- [RFC 9619](https://datatracker.ietf.org/doc/html/rfc9619): a query has exactly one question
- [IANA root servers](https://www.iana.org/domains/root/servers)


```
Message
├── Header (always 12 bytes)
│   ├── ID        2 bytes   matches a response to its query
│   ├── FLAGS     2 bytes   7 small fields packed into 16 bits (below)
│   ├── QDCOUNT   2 bytes   how many questions follow
│   ├── ANCOUNT   2 bytes   how many answer records
│   ├── NSCOUNT   2 bytes   how many authority records
│   └── ARCOUNT   2 bytes   how many additional records
├── Question section   (QDCOUNT × Question)
│   └── Question = QNAME (variable) + QTYPE (2) + QCLASS (2)
├── Answer section     (ANCOUNT × Resource Record)
├── Authority section  (NSCOUNT × Resource Record)
└── Additional section (ARCOUNT × Resource Record)
        └── Resource Record = NAME (variable) + TYPE (2) + CLASS (2)
                              + TTL (4) + RDLENGTH (2) + RDATA (RDLENGTH bytes)
```
