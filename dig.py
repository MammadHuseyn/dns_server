import sys
import argparse
import struct

from dns.encoder import build_query, encode_message
from dns.transport import send_query, check_response
from dns.constants import FLAG_AA, FLAG_QR, FLAG_RA, FLAG_RD, FLAG_TC, RCODE_MASK, OPCODE_SHIFT, Rcode, RecordType, RecordClass
from dns.decoder import decode_message
from dns.resolver import resolve,NameNotFoundError

def dns_value_name(enum_class, value, fallback):
    try:
        return enum_class(value).name
    except ValueError:
        return f"{fallback}{value}"

def record_type_name(value):
    return dns_value_name(RecordType, value, "TYPE")

def record_class_name(value):
    return dns_value_name(RecordClass, value, "CLASS")

def label(value):
    return value.name if hasattr(value, "name") else str(value)

def show_section(title, items, format_item):
    print(f"\n{title} ({len(items)})")
    print("-" * 50)
    if items:
        for item in items:
            print(format_item(item))
    else:
        print("(none)")

def format_record(r):
    data = r.rdata.hex(" ") if isinstance(r.rdata, bytes) else r.rdata
    return (
        f"{r.name}  {r.ttl}s  {record_class_name(r.rclass)}  "
        f"{record_type_name(r.rtype)}  {data}"
    )

if __name__ == '__main__':

    parser = argparse.ArgumentParser()
    parser.add_argument('domain')
    parser.add_argument('q_id', nargs='?', type  = int, default=None)
    parser.add_argument('-s','--server', default='8.8.8.8')
    parser.add_argument('-n','--no-recurse', action = 'store_true')
    parser.add_argument('-r','--resolver', action="store_true")
    parser.add_argument('-v', '--verbose', default=False)
    parser.add_argument('-p','--port', type=int, default=53)
    args = parser.parse_args()

    if args.resolver:
        try:
            records = resolve(args.domain)
            show_section("Answers", records, format_record)
        except NameNotFoundError:
            raise print(f'{args.domain}: name does not exists (NXDOMAIN)')
        
    else: 
        query = encode_message(build_query(name = args.domain, query_id=args.q_id, recursion_desired=not args.no_recurse))

        response = send_query(query, args.server, port = args.port)
        check_response(query, response)

        msg = decode_message(response)

        h = msg.header
        print(f"ID: {h.q_id} | Response: {h.qr} | Opcode: {label(h.opcode)} | Rcode: {label(h.rcode)}")
        print(f"Flags: AA={h.aa} TC={h.tc} RD={h.rd} RA={h.ra}")
        print(f"Counts: Questions={h.qdcount} Answers={h.ancount} Authorities={h.nscount} Additionals={h.arcount}")

        show_section("Questions", msg.questions, lambda q: (
            f"{q.qname}  {record_type_name(q.qtype)}  "
            f"{record_class_name(q.qclass)}"))

        show_section("Answers", msg.answers, format_record)
        show_section("Authorities", msg.authorities, format_record)
        show_section("Additionals", msg.additionals, format_record)

  