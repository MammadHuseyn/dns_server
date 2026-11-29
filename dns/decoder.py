
import struct

from .constants import (
    FLAG_AA,
    FLAG_QR,
    FLAG_RA,
    FLAG_RD,
    FLAG_TC,
    OPCODE_SHIFT,
    RCODE_MASK,
)
from .message import Header

def decode_name(data, offset):

    labels = []

    while True:
        if offset<0 or offset >= len(data):
            raise ValueError('offset is wrong')

        length = data[offset]
        offset+=1


        if length==0:
            return '.'.join(labels), offset

        if length & 0xC0 == 0xC0:
            raise NotImplementedError('compression pointer')
        if length & 0xC0:
            raise ValueError('invalid label lenght')

        label_end = offset+length
        if label_end > len(data):
            raise ValueError('dns label extends past the end o data')

        labels.append(data[offset:label_end].decode('ascii'))
        offset = label_end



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

