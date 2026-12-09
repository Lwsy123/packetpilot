"""Curated catalog of testable requirements, each tied to verbatim RFC text.

`strength` records how strong the normative basis is:
  MUST        explicit RFC 2119 requirement
  SHOULD      RFC 2119 recommendation (reported as a SHOULD-level deviation)
  definition  behaviour implied by the protocol definition (no RFC 2119 keyword)
  robustness  no normative text; reported as an anomaly, never as an RFC violation
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Requirement:
    id: str
    family: str
    rfc: str | None
    section: str | None
    strength: str
    quote: str | None
    summary: str


REQUIREMENTS: list[Requirement] = [
    Requirement("R1035_ID_COPY", "basic", "1035", "4.1.1", "definition",
                "This identifier is copied the corresponding reply and can be used by the requester to match up replies to outstanding queries.",
                "Response ID must equal the query ID."),
    Requirement("R1035_QR", "basic", "1035", "4.1.1", "definition",
                "A one bit field that specifies whether this message is a query (0), or a response (1).",
                "Responses must have QR=1."),
    Requirement("R1035_RD_COPY", "basic", "1035", "4.1.1", "definition",
                "this bit may be set in a query and is copied into the response.",
                "RD bit of the query must be copied into the response."),
    Requirement("R1035_NXDOMAIN", "basic", "1035", "4.1.1", "definition",
                "this code signifies that the domain name referenced in the query does not exist.",
                "Authoritative answer for a non-existent name must be RCODE 3 (NXDOMAIN)."),
    Requirement("R2308_SOA_NEG", "basic", "2308", "3", "MUST",
                "Name servers authoritative for a zone MUST include the SOA record of the zone in the authority section of the response when reporting an NXDOMAIN or indicating that no data of the requested type exists.",
                "Authoritative NXDOMAIN / NODATA answers carry the zone SOA in the authority section."),
    Requirement("R6891_OPT_ECHO", "edns", "6891", "6.1.1", "MUST",
                "If an OPT record is present in a received request, compliant responders MUST include an OPT record in their respective responses.",
                "EDNS query => response carries an OPT RR."),
    Requirement("R6891_NO_UNSOLICITED_OPT", "edns", "6891", "7", "MUST",
                "Lack of presence of an OPT record in a request MUST be taken as an indication that the requestor does not implement any part of this specification and that the responder MUST NOT include an OPT record in its response.",
                "Non-EDNS query => response has no OPT RR."),
    Requirement("R6891_BADVERS", "edns", "6891", "6.1.3", "MUST",
                "If a responder does not implement the VERSION level of the request, then it MUST respond with RCODE=BADVERS.",
                "Unsupported EDNS version => RCODE BADVERS (16)."),
    Requirement("R6891_MIN_PAYLOAD", "edns", "6891", "6.2.5", "MUST",
                "Values of less than 512 bytes MUST be treated as equal to 512 bytes.",
                "Advertised UDP payload < 512 must be treated as 512 (no truncation below 512)."),
    Requirement("R1035_UDP_512", "truncation", "1035", "4.2.1", "definition",
                "Messages carried by UDP are restricted to 512 bytes (not counting the IP or UDP headers). Longer messages are truncated and the TC bit is set in the header.",
                "Without EDNS, UDP responses are <= 512 bytes and truncation sets TC."),
    Requirement("R6891_TC_KEEPS_OPT", "truncation", "6891", "7", "MUST",
                "The minimal response MUST be the DNS header, question section, and an OPT record. This MUST also occur when a truncated response (using the DNS header's TC bit) is returned.",
                "Truncated responses to EDNS queries still carry the OPT RR."),
    Requirement("R7766_TCP_SUPPORT", "truncation", "7766", "5", "MUST",
                "All general-purpose DNS implementations MUST support both UDP and TCP transport.",
                "Server must answer DNS over TCP."),
    Requirement("R7766_TCP_COMPLETE", "truncation", "7766", "5", "MUST",
                "Authoritative server implementations MUST support TCP so that they do not limit the size of responses to what fits in a single UDP packet.",
                "TCP responses must not be truncated to UDP sizes."),
    Requirement("R1035_TCP_LENGTH", "truncation", "1035", "4.2.2", "definition",
                "The message is prefixed with a two byte length field which gives the message length, excluding the two byte length field.",
                "TCP length prefix equals the DNS message length."),
    Requirement("R7766_PIPELINE", "truncation", "7766", "6.2.1.1", "MUST",
                "DNS servers (especially recursive) MUST expect to receive pipelined queries.",
                "All pipelined queries on one TCP connection get answered."),
    Requirement("R7766_LEN_SAME_SEGMENT", "truncation", "7766", "8", "SHOULD",
                "DNS clients and servers SHOULD pass the two-octet length field, and the message described by that length field, to the TCP layer at the same time",
                "TCP length prefix and message are written together, not as a lone 2-byte segment (observed on captured traffic)."),
    Requirement("R1035_FORMERR", "malformed", "1035", "4.1.1", "definition",
                "Format error - The name server was unable to interpret the query.",
                "Unparseable queries get FORMERR (or are dropped), never a NOERROR answer."),
    Requirement("R6891_MULTI_OPT", "malformed", "6891", "6.1.1", "MUST",
                "If a query message with more than one OPT RR is received, a FORMERR (RCODE=1) MUST be returned.",
                "Query with two OPT RRs => FORMERR."),
    Requirement("R6891_BAD_OPTION", "malformed", "6891", "7", "MUST",
                "If there is a problem with processing the OPT record itself, such as an option value that is badly formatted or that includes out-of-range values, a FORMERR MUST be returned. If this occurs, the response MUST include an OPT record.",
                "Badly formatted EDNS option => FORMERR with an OPT RR."),
    Requirement("X_LIVENESS", "malformed", None, None, "robustness", None,
                "Server keeps answering valid queries after receiving malformed input (no RFC text; robustness anomaly)."),
]
REQ = {r.id: r for r in REQUIREMENTS}
FAMILIES = {
    "basic": "Basic query/response validation (RFC 1035 header semantics, RFC 2308 negative answers)",
    "edns": "EDNS(0) capability and UDP payload negotiation (RFC 6891)",
    "truncation": "Truncation and TCP fallback (RFC 1035 4.2, RFC 6891 7, RFC 7766)",
    "malformed": "Malformed DNS message handling (RFC 1035 4.1.1, RFC 6891 6.1.1/7)",
}


def catalog_text() -> str:
    lines = []
    for fam, title in FAMILIES.items():
        lines.append(f"[{fam}] {title}")
        for r in REQUIREMENTS:
            if r.family == fam:
                cite = f"RFC {r.rfc} s{r.section}" if r.rfc else "no RFC text"
                lines.append(f"  - {r.id} ({r.strength}; {cite}): {r.summary}")
    return "\n".join(lines)
