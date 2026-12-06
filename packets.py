from scapy.all import DNS, IP, TCP, UDP, PcapReader

SYN = 0x02
SYN_ACK = 0x12


def syn_attempts(capture):
    """Yield (time, src, dst, sport, dport, seq) for each IPv4 TCP SYN that is not a SYN-ACK."""
    with PcapReader(capture) as packets:
        for pkt in packets:
            if IP in pkt and TCP in pkt and pkt[TCP].flags & SYN_ACK == SYN:
                ip, tcp = pkt[IP], pkt[TCP]
                yield pkt.time, ip.src, ip.dst, tcp.sport, tcp.dport, tcp.seq


def dns_queries(capture):
    """Yield (time, src, dst, name, qtype) for each IPv4 UDP DNS query sent to port 53."""
    with PcapReader(capture) as packets:
        for pkt in packets:
            if IP in pkt and UDP in pkt and pkt[UDP].dport == 53 and DNS in pkt:
                dns = pkt[DNS]
                if dns.qr == 0 and dns.qd:
                    query = dns.qd[0]
                    name = query.qname.decode("ascii", "replace").rstrip(".")
                    yield pkt.time, pkt[IP].src, pkt[IP].dst, name, query.qtype
