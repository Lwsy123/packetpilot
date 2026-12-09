"""On-the-wire capture with tcpdump (docker mode) and per-probe wire analysis.

Each executor batch runs inside a `WireCapture` that records every packet exchanged
with the target (including non-first IP fragments, which carry no port numbers).
`annotate` then matches packets to probes by the client's source port and adds a
`wire` dict to each observation: IP fragmentation, DF bit, TCP handshake / RST,
data-segment sizes, whether a 2-byte length prefix travelled alone in a segment,
and whether the DNS bytes on the wire equal what the socket API returned.
"""
from __future__ import annotations

import os
import select
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from .. import config


class WireCapture:
    def __init__(self, host: str, port: int):
        self.host, self.port = host, port
        fd, self.path = tempfile.mkstemp(prefix="pp-wire-", suffix=".pcap")
        os.close(fd)
        self.proc = None
        self.error = None

    def __enter__(self) -> "WireCapture":
        flt = f"host {self.host} and (port {self.port} or ((ip[6:2] & 0x1fff) != 0))"
        try:
            self.proc = subprocess.Popen(["tcpdump", "-i", config.CAPTURE_IFACE, "--immediate-mode", "-U", "-n", "-s", "0", "-w", self.path, flt],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except FileNotFoundError:
            self.error = "tcpdump not available"
            return self
        deadline = time.time() + 5
        buf = b""
        while time.time() < deadline:  # wait for "listening on ..." so no packet is missed
            r, _, _ = select.select([self.proc.stderr], [], [], 0.2)
            if r:
                buf += os.read(self.proc.stderr.fileno(), 4096)
                if b"listening on" in buf:
                    break
            if self.proc.poll() is not None:
                self.error = buf.decode(errors="replace").strip() or "tcpdump exited"
                break
        return self

    def __exit__(self, *exc) -> None:
        if self.proc and self.proc.poll() is None:
            time.sleep(0.4)  # let trailing packets (FIN, late fragments) arrive
            self.proc.send_signal(signal.SIGINT)
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def _payload(pkt, layer) -> bytes:
    """Transport payload without Ethernet padding."""
    from scapy.all import IP  # type: ignore
    ip = pkt[IP]
    l4 = pkt[layer]
    hdr = 8 if layer.__name__ == "UDP" else l4.dataofs * 4
    n = ip.len - ip.ihl * 4 - hdr
    return bytes(l4.payload)[: max(n, 0)]


def annotate(observations: list[dict], pcap_path: str, server: str) -> None:
    from scapy.all import IP, TCP, UDP, defragment, rdpcap  # type: ignore
    try:
        pkts = [p for p in rdpcap(pcap_path) if IP in p]
    except Exception:
        return
    for obs in observations:
        transport = obs["probe"]["transport"]
        sock_in = [bytes.fromhex(e["data"]) for e in obs.get("exchanges", []) if e["dir"] == "in"]
        if transport == "udp":
            sport = obs.get("udp_sport")
            if sport is None:
                continue
            q = [p for p in pkts if UDP in p and p[IP].dst == server and p[UDP].sport == sport and p[IP].frag == 0]
            first = [p for p in pkts if UDP in p and p[IP].src == server and p[IP].frag == 0 and p[UDP].dport == sport]
            ids = {p[IP].id for p in first}
            frags = [p for p in pkts if p[IP].src == server and p[IP].id in ids and (p[IP].flags.MF or p[IP].frag > 0)]
            whole = [p for p in first if not p[IP].flags.MF]
            datagrams = []
            if frags:
                try:
                    for d in defragment(frags):
                        if UDP in d:
                            datagrams.append(bytes(d[UDP].payload))
                except Exception:
                    pass
            datagrams += [_payload(p, UDP) for p in whole]
            obs["wire"] = {
                "captured": True, "query_packets": len(q), "response_datagrams": len(first),
                "ip_fragments": len(frags) if frags else (1 if first else 0),
                "df": any(bool(p[IP].flags.DF) for p in first),
                "response_ip_bytes": sum(p[IP].len for p in (frags or first)),
                "wire_matches_socket": (sorted(datagrams) == sorted(sock_in)) if (datagrams or sock_in) else None,
            }
        else:
            sport = obs.get("tcp_sport")
            if sport is None:
                continue
            conv = [p for p in pkts if TCP in p and ((p[IP].dst == server and p[TCP].sport == sport) or
                                                    (p[IP].src == server and p[TCP].dport == sport))]
            srv = [p for p in conv if p[IP].src == server]
            seen, stream, seg_lens = set(), [], []
            for p in sorted((p for p in srv if _payload(p, TCP)), key=lambda p: p[TCP].seq):
                data = _payload(p, TCP)
                if p[TCP].seq in seen:  # retransmission
                    continue
                seen.add(p[TCP].seq)
                stream.append(data)
                seg_lens.append(len(data))
            obs["wire"] = {
                "captured": True, "packets": len(conv),
                "syn_ack": any(p[TCP].flags & 0x12 == 0x12 for p in srv),
                "rst_from_server": any(p[TCP].flags & 0x04 for p in srv),
                "server_data_segments": seg_lens[:20],
                "len_prefix_alone": any(n == 2 for n in seg_lens),
                "wire_matches_socket": (b"".join(stream) == b"".join(sock_in)) if (stream or sock_in) else None,
            }


def merge_for_run(pcaps: list[str], observations: list[dict], out: str | Path) -> int:
    """Merge a run's capture files, keeping only packets of this run's probes."""
    from scapy.all import IP, TCP, UDP, rdpcap, wrpcap  # type: ignore
    ports = {o.get("udp_sport") for o in observations} | {o.get("tcp_sport") for o in observations}
    ports.discard(None)
    keep, frag_ids = [], set()
    allp = []
    for f in pcaps:
        try:
            allp += list(rdpcap(f))
        except Exception:
            continue
    for p in allp:
        if IP not in p:
            continue
        l4 = p[UDP] if UDP in p else (p[TCP] if TCP in p else None)
        if l4 is not None and p[IP].frag == 0 and (l4.sport in ports or l4.dport in ports):
            keep.append(p)
            if p[IP].flags.MF:
                frag_ids.add((p[IP].src, p[IP].id))
    keep += [p for p in allp if IP in p and p[IP].frag > 0 and (p[IP].src, p[IP].id) in frag_ids]
    keep.sort(key=lambda p: float(p.time))
    if keep:
        wrpcap(str(out), keep)
    return len(keep)
