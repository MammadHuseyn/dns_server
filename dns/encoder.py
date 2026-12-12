import ipaddress
import struct
from .constants import MAX_LABEL_LEN, MAX_NAME_LEN, RecordClass, RecordType
from .message import Header, Question, Message, SOA
import secrets

def encode_header(header):
    return struct.pack(
        '>6H',
        header.q_id,
        header.flags(),
        header.qdcount,
        header.ancount,
        header.nscount,
        header.arcount,
    )


def encode_name(name: str):
    name = name.removesuffix('.')
    res = bytearray()
    if name=="":
        return b'\x00'
    
    for i in name.split("."):
        if not i:
            raise ValueError('DNS name contains empty label.')

        encoded_label = i.encode('ascii')

        if len(encoded_label)>MAX_LABEL_LEN:
            raise ValueError('Name label is too long.')
        
        res.append(len(encoded_label))
        res.extend(encoded_label)
    res.append(0)

    if len(res) > MAX_NAME_LEN:
            raise ValueError('DNS address is too long.')
    return bytes(res)


def encode_question(question):
    return encode_name(question.qname) + struct.pack(
        '>2H',
        question.qtype,
        question.qclass,
    )

def encode_message(message):
    message.header.qdcount = len(message.questions)
    message.header.ancount = len(message.answers)
    message.header.nscount = len(message.authorities)
    message.header.arcount = len(message.additionals)

    res = encode_header(message.header)

    for question in message.questions:
        res += encode_question(question)
    for answer in message.answers:
        res += encode_record(answer)
    for authority in message.authorities:
        res+= encode_record(authority)
    for additional in message.additionals:
        res += encode_record(additional)

    return res

def build_query(name, qtype=RecordType.A, qclass=RecordClass.IN, recursion_desired=True, query_id=None):
    if query_id is None:
        query_id = secrets.randbelow(65536)
    header = Header(query_id, rd=recursion_desired)
    question = Question(qname=name, qtype=qtype, qclass=qclass)
    message = Message(header, [question])
    return message


# Step 5

def encode_rdata(rtype, rdata):
    if rtype == RecordType.A:
        if not isinstance(rdata, str):
            raise ValueError('A record data must be an IPv4 address string')
        return ipaddress.IPv4Address(rdata).packed
        #it returns its four byte network representation
        #192.0.2.1 -> C0 00 02 01

    if rtype == RecordType.AAAA:
        if not isinstance(rdata, str):
            raise ValueError('AAAA record data must be an IPv6 address string')
        return ipaddress.IPv6Address(rdata).packed

    if rtype in (RecordType.NS, RecordType.CNAME, RecordType.PTR):
        if not isinstance(rdata, str):
            raise ValueError('Record name data must be a string')
        return encode_name(rdata)

    if rtype == RecordType.SOA:
        if not isinstance(rdata, SOA):
            raise ValueError('SOA record data must be an SOA instance')
        return (
            encode_name(rdata.mname)
            + encode_name(rdata.rname)
            + struct.pack(
                '>5I',
                rdata.serial,
                rdata.refresh,
                rdata.retry,
                rdata.expire,
                rdata.minimum,
            )
        )

    if isinstance(rdata, (bytes, bytearray, memoryview)):
        return bytes(rdata)
    raise ValueError('Opaque record data must be bytes')

def encode_record(record):
    rdata_bytes = encode_rdata(record.rtype, record.rdata)

    header_fields = struct.pack('>HHIH',
                         record.rtype,
                         record.rclass,
                         record.ttl,
                         len(rdata_bytes))

    return encode_name(record.name) + header_fields + rdata_bytes    
