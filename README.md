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
