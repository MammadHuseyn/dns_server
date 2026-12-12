
import ipaddress
import struct

from .constants import(
    RecordType,
)

from .constants import (
    FLAG_AA,
    FLAG_QR,
    FLAG_RA,
    FLAG_RD,
    FLAG_TC,
    OPCODE_SHIFT,
    RCODE_MASK,
)
from .message import Header, Question, Message, ResourceRecord, SOA

def decode_name(data, offset):

    start_offset = offset
    labels = []

    while True:
        if offset<0 or offset >= len(data):
            raise ValueError('offset is wrong')

        length = data[offset]
        offset+=1


        if length==0:
            return '.'.join(labels), offset

        if length & 0xC0 == 0xC0:
            if offset >= len(data):
                raise ValueError('compression pointer extends past the end of data')

            target = ((length & 0x3F) << 8) | data[offset]
            if target >= start_offset:
                raise ValueError('compression pointer does not point backwards')

            suffix, _ = decode_name(data, target)
            if suffix:
                labels.append(suffix)
            return '.'.join(labels), offset + 1

        if length & 0xC0:
            raise ValueError('invalid label lenght')

        label_end = offset+length
        if label_end > len(data):
            raise ValueError('dns label extends past the end o data')

        labels.append(data[offset:label_end].decode('ascii'))
        offset = label_end


def decode_question(data, offset):
    qname, q_offset = decode_name(data, offset)
    if q_offset+4 > len(data):
        raise ValueError('question does not contain class or type')
        
    qtype, qclass = struct.unpack(">HH", data[q_offset:q_offset+4])
    return Question(qname, qtype, qclass), q_offset+4



def decode_rdata(data, rtype, rdata_start, rdlength):
    rdata_end = rdata_start + rdlength
    if rdata_start < 0 or rdata_end > len(data):
        raise ValueError('record data extends past the end of the message')

    rdata = data[rdata_start:rdata_end]
    if rtype == RecordType.A:
        if rdlength != 4:
            raise ValueError('A record data must be 4 bytes')
        return str(ipaddress.IPv4Address(rdata)), rdata_end

    if rtype == RecordType.AAAA:
        if rdlength != 16:
            raise ValueError('AAAA record data must be 16 bytes')
        return str(ipaddress.IPv6Address(rdata)), rdata_end

    if rtype in (RecordType.NS, RecordType.CNAME, RecordType.PTR):
        name, name_end = decode_name(data, rdata_start)
        if name_end != rdata_end:
            raise ValueError('record name does not match the declared data length')
        return name, rdata_end

    if rtype == RecordType.SOA:
        mname, offset = decode_name(data, rdata_start)
        rname, offset = decode_name(data, offset)
        if offset + 20 > rdata_end:
            raise ValueError('SOA record data is too short')
        if offset + 20 != rdata_end:
            raise ValueError('SOA record data does not match the declared data length')
        serial, refresh, retry, expire, minimum = struct.unpack(
            '>5I', data[offset:offset + 20]
        )
        return SOA(mname, rname, serial, refresh, retry, expire, minimum), rdata_end

    return rdata, rdata_end


def decode_record(data, offset):
    name, record_offset = decode_name(data, offset)
    if record_offset + 10 > len(data):
        raise ValueError('resource record header extends past the end of the message')

    rtype, rclass, ttl, rdlength = struct.unpack(">HHIH", data[record_offset:record_offset + 10])
    rdata_start = record_offset + 10
    rdata, rdata_offset = decode_rdata(data, rtype, rdata_start, rdlength)
    return ResourceRecord(name, rtype, rclass, ttl, rdata), rdata_offset



def decode_header(data):
    if len(data) < 12:
        raise ValueError('Data is too short(12)')

    q_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(">6H", data[:12])

    return Header(
        q_id,
        qr=bool(flags & FLAG_QR),
        opcode=(flags >> OPCODE_SHIFT) & 0xF,
        aa=bool(flags & FLAG_AA),
        tc=bool(flags & FLAG_TC),
        rd=bool(flags & FLAG_RD),
        ra=bool(flags & FLAG_RA),
        rcode=flags & RCODE_MASK,
        qdcount=qdcount,
        ancount=ancount,
        nscount=nscount,
        arcount=arcount,
    )


def read_records(data, offset, count):
    records = []
    for _ in range(count):
        record, offset = decode_record(data, offset)
        records.append(record)
    return records, offset


def decode_message(data):
    header = decode_header(data)
    offset = 12

    questions = []
    for _ in range(header.qdcount):
        question, offset = decode_question(data, offset)
        questions.append(question)

    answers, offset = read_records(data, offset, header.ancount)
    authorities, offset = read_records(data, offset, header.nscount)
    additionals, offset = read_records(data, offset, header.arcount)

    if offset != len(data):
        raise ValueError('something is wrong with the packet')

    return Message(header, questions, answers, authorities, additionals)


