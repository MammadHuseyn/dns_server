from dns.constants import RecordType, Rcode, UDP_MAX_SIZE, Opcode, RecordClass
from dns.message import Header, Message
from dns.resolver import resolve, NameNotFoundError
from dns.encoder import encode_message, encode_record
from dns.decoder import decode_message, decode_header
import socket, time, traceback

def build_response(query, answers, rcode=Rcode.NOERROR):
    header = Header(
        query.header.q_id,
        qr=True,
        opcode=query.header.opcode,
        aa=False,
        rd=query.header.rd,
        ra=True,
        rcode=rcode,
    )
    return Message(
        header=header, questions=list(query.questions), answers=answers
    )

def handle_query(data):

    if len(data) < 12:
        return None
    
    header = decode_header(data)
    if header.qr:
        return None
    
    try:
        query = decode_message(data)
    except ValueError:
        query = Message(header)
        return encode_message(build_response(query, [], Rcode.FORMATERROR))

    if header.opcode != Opcode.QUERY:
        response = build_response(query, [], Rcode.NOIMP)
    elif len(query.questions) != 1:
        response =  build_response(query, [], Rcode.FORMATERROR)
    elif query.questions[0].qclass != RecordClass.IN:
        response = build_response(query, [], Rcode.NOIMP)

    else:
        question = query.questions[0]
        try:
            answers = resolve(question.qname, question.qtype, verbose=True)
            response = build_response(query, answers)
        except NameNotFoundError:
            response = build_response(query, [], Rcode.NAMEERROR)
        except Exception:
            traceback.print_exc()
            response = build_response(query, [], Rcode.SERVERFAIL)

    return encode_message(response)



def serve(host="127.0.0.1", port=5300):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((host, port))
        print(f"Listening on {host}:{port}")

        while True:
            try:
                
                data, client = sock.recvfrom(UDP_MAX_SIZE)
                start = time.perf_counter()
                print(f"received {len(data)} bytes from {client}")

                response = handle_query(data)
                if response is None:
                    continue

                if len(response) > UDP_MAX_SIZE:
                    message = decode_message(response)
                    message.header.tc = True
                    message.answers = []
                    response = encode_message(message)

                
                sock.sendto(response, client)
                elapsed = time.perf_counter() - start
                print(f"{client} answered in {elapsed:.2f}s")
            except Exception:
                traceback.print_exc()


if __name__ == "__main__":
    serve()