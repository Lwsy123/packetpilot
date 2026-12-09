"""Write a *reconstructed* PCAP from the exact DNS bytes the executor sent and
received. DNS payloads are byte-exact; IP/UDP/TCP headers (including the TCP
handshake and sequence numbers) are synthesized, because capturing on the
macOS loopback interface requires root privileges."""
from __future__ import annotations

from pathlib import Path

from scapy.all import IP, TCP, UDP, Raw, wrpcap  # type: ignore

CLIENT = "127.0.0.1"
SERVER = "127.0.0.1"


def write_pcap(observations: list[dict], path: str | Path) -> int:
    pkts = []
    for obs in observations:
        sport_default = 40000 + (abs(hash(obs["probe_id"])) % 20000)
        dport = int(obs["target"].split(":")[1])
        exch = obs.get("exchanges", [])
        transport = obs["probe"]["transport"]
        t_first = exch[0]["t"] if exch else 0.0
        if transport == "udp":
            for e in exch:
                sport = e.get("sport", sport_default)
                data = bytes.fromhex(e["data"])
                if e["dir"] == "out":
                    p = IP(src=CLIENT, dst=SERVER) / UDP(sport=sport, dport=dport) / Raw(data)
                else:
                    p = IP(src=SERVER, dst=CLIENT) / UDP(sport=dport, dport=sport) / Raw(data)
                p.time = e["t"]
                pkts.append(p)
        else:
            sport = obs.get("tcp_sport", sport_default)
            if obs["status"] == "refused":
                syn = IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=dport, flags="S", seq=1000)
                rst = IP(src=SERVER, dst=CLIENT) / TCP(sport=dport, dport=sport, flags="RA", seq=0, ack=1001)
                syn.time = rst.time = obs["exchanges"][0]["t"] if exch else 0.0
                pkts += [syn, rst]
                continue
            cseq, sseq = 1000, 5000
            t = t_first - 0.0003
            hs = [IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=dport, flags="S", seq=cseq - 1),
                  IP(src=SERVER, dst=CLIENT) / TCP(sport=dport, dport=sport, flags="SA", seq=sseq - 1, ack=cseq),
                  IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=dport, flags="A", seq=cseq, ack=sseq)]
            for i, h in enumerate(hs):
                h.time = t + i * 0.0001
            pkts += hs
            for e in exch:
                data = bytes.fromhex(e["data"])
                if e["dir"] == "out":
                    p = IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=dport, flags="PA", seq=cseq, ack=sseq) / Raw(data)
                    cseq += len(data)
                else:
                    p = IP(src=SERVER, dst=CLIENT) / TCP(sport=dport, dport=sport, flags="PA", seq=sseq, ack=cseq) / Raw(data)
                    sseq += len(data)
                p.time = e["t"]
                pkts.append(p)
            fin = IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=dport, flags="FA", seq=cseq, ack=sseq)
            fin.time = (exch[-1]["t"] if exch else t) + 0.0005
            pkts.append(fin)
    if pkts:
        wrpcap(str(path), pkts)
    return len(pkts)
