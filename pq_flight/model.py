"""Size model for a TLS 1.3 full handshake (RFC 8446) over TCP or QUIC (RFC 9000).

Sizes are wire bytes. Public key sizes include a typical SubjectPublicKeyInfo
wrapper. Signature sizes are the encoded signature value. Falcon (FN-DSA) and
ECDSA signatures are variable length; the numbers are typical values.
"""
from dataclasses import dataclass, field
import math

# name: (SubjectPublicKeyInfo bytes, signature bytes)
ALGS = {
    "ecdsa-p256":   (91, 72),
    "ecdsa-p384":   (120, 104),
    "ed25519":      (44, 64),
    "rsa-2048":     (294, 256),
    "rsa-4096":     (550, 512),
    "ml-dsa-44":    (1312 + 22, 2420),     # FIPS 204
    "ml-dsa-65":    (1952 + 22, 3309),
    "ml-dsa-87":    (2592 + 22, 4627),
    "fn-dsa-512":   (897 + 22, 666),       # Falcon-512, average signature
    "fn-dsa-1024":  (1793 + 22, 1280),
    "slh-dsa-128s": (32 + 20, 7856),       # FIPS 205
    "slh-dsa-128f": (32 + 20, 17088),
    "slh-dsa-192s": (48 + 20, 16224),
    "mayo-1":       (1420 + 22, 454),      # NIST additional signatures round 2
    "uov-is":       (412160 + 22, 96),
}

# key_share bytes: (client share, server share)
KEMS = {
    "x25519": (32, 32),
    "secp256r1": (65, 65),
    "mlkem768": (1184, 1088),                # FIPS 203
    "mlkem1024": (1568, 1568),
    "x25519mlkem768": (1216, 1120),          # draft-ietf-tls-ecdhe-mlkem
    "secp256r1mlkem768": (1249, 1153),
}

CERT_FIXED = 380        # names, validity, extensions, serial, algorithm ids
SCT_FIXED = 47          # version, log id, timestamp, extensions, hash/sig alg


@dataclass
class Config:
    kem: str = "x25519mlkem768"
    leaf: str = "ml-dsa-44"            # algorithm of the leaf (server) key
    chain: list = field(default_factory=lambda: ["ml-dsa-44", "ml-dsa-44"])
    # chain[i] is the key algorithm of the issuer of cert i (chain[0] signs the leaf);
    # the last issuer is the root, whose cert is not sent.
    scts: int = 2
    sct_alg: str = "ecdsa-p256"
    ocsp_staple: int = 0               # bytes of stapled OCSP response
    compression: float = 1.0           # RFC 8879 ratio (compressed/original), 1.0 = off
    transport: str = "tcp"             # tcp | quic
    mss: int = 1460                    # TCP payload per segment
    initcwnd: int = 10                 # segments (RFC 6928)
    quic_payload: int = 1200           # QUIC datagram payload budget
    client_initial: int = 0            # QUIC: client bytes before server replies (0 = auto)
    rtt_ms: float = 50.0
    sni: str = "www.example.com"


def _check(cfg):
    for a in [cfg.leaf, cfg.sct_alg] + list(cfg.chain):
        if a not in ALGS:
            raise ValueError(f"unknown signature algorithm: {a} (known: {', '.join(ALGS)})")
    if cfg.kem not in KEMS:
        raise ValueError(f"unknown key exchange: {cfg.kem} (known: {', '.join(KEMS)})")
    if not cfg.chain:
        raise ValueError("chain needs at least one issuer")
    if not 0 < cfg.compression <= 1:
        raise ValueError("compression must be in (0, 1]")


def client_hello(cfg):
    c, _ = KEMS[cfg.kem]
    base = 4 + 2 + 32 + 33 + 8 + 2          # handshake hdr, version, random, session id, suites, comp
    ext = 0
    ext += 4 + 5 + len(cfg.sni)              # server_name
    ext += 4 + 2 + 2 + 2 + c                 # key_share with one share
    ext += 4 + 2 + 2 * 4                     # supported_groups
    ext += 4 + 2 + 2 * 10                    # signature_algorithms
    ext += 4 + 3 + 2                         # supported_versions
    ext += 4 + 2 + 14                        # alpn h2, http/1.1
    ext += 4 + 1 + 1                         # psk modes
    ext += 4 + 4 if cfg.compression < 1 else 0
    return base + 2 + ext


def cert_entry(subject_alg, issuer_alg):
    spki, _ = ALGS[subject_alg]
    _, sig = ALGS[issuer_alg]
    der = CERT_FIXED + spki + sig + 12      # tbs + sigAlg + bitstring wrappers
    return 3 + der + 2                      # cert_data length + extensions length


def server_flight(cfg):
    _, s = KEMS[cfg.kem]
    parts = {}
    parts["ServerHello"] = 4 + 2 + 32 + 33 + 2 + 1 + 2 + (4 + 2) + (4 + 4 + s)
    parts["EncryptedExtensions"] = 4 + 2 + 7
    subjects = [cfg.leaf] + list(cfg.chain[:-1])
    certs = sum(cert_entry(sub, iss) for sub, iss in zip(subjects, cfg.chain))
    _, sctsig = ALGS[cfg.sct_alg]
    sct = cfg.scts * (2 + SCT_FIXED + sctsig)
    staple = cfg.ocsp_staple
    raw = 4 + 1 + 3 + certs + (2 + sct if cfg.scts else 0) + (4 + staple if staple else 0)
    parts["Certificate"] = math.ceil(raw * cfg.compression) + (8 if cfg.compression < 1 else 0)
    parts["CertificateVerify"] = 4 + 2 + 2 + ALGS[cfg.leaf][1]
    parts["Finished"] = 4 + 32
    return parts


def _tls_records(nbytes, encrypted=True):
    recs = math.ceil(nbytes / 16384) or 1
    return nbytes + recs * (5 + (17 if encrypted else 0))


def budget(cfg: Config):
    _check(cfg)
    ch = client_hello(cfg)
    parts = server_flight(cfg)
    sh = parts["ServerHello"]
    enc = sum(v for k, v in parts.items() if k != "ServerHello")
    ch_wire = _tls_records(ch, encrypted=False)
    sf_wire = _tls_records(sh, encrypted=False) + _tls_records(enc)
    out = {"client_hello": ch, "server_parts": parts, "client_wire": ch_wire, "server_wire": sf_wire}
    if cfg.transport == "tcp":
        client_pkts = math.ceil(ch_wire / cfg.mss)
        pkts = math.ceil(sf_wire / cfg.mss)
        cwnd, sent, rounds = cfg.initcwnd, 0, 0
        while sent < pkts:
            sent += cwnd; cwnd *= 2; rounds += 1
        out.update(client_packets=client_pkts, server_packets=pkts, server_rounds=rounds,
                   extra_rtts=rounds - 1,
                   reason="server flight exceeds initcwnd" if rounds > 1 else "fits in initcwnd")
        # TCP handshake (1) + TLS (1) + extra slow start rounds
        out["handshake_rtts"] = 2 + (rounds - 1)
    elif cfg.transport == "quic":
        overhead = 1 + 20 + 20 + 4 + 2 + 16 + 8   # long header, cids, pn, length, aead, crypto frame
        per = cfg.quic_payload - overhead
        client_pkts = math.ceil(ch_wire / per)
        client_bytes = cfg.client_initial or client_pkts * cfg.quic_payload   # Initials padded to 1200
        limit = 3 * client_bytes                    # RFC 9000 section 8.1 amplification limit
        server_bytes = math.ceil(sf_wire / per) * cfg.quic_payload
        # Round 0: limited by both the 3x amplification limit and the initial window
        # (RFC 9002: 10 datagrams). The client's first Handshake packet validates its
        # address (RFC 9000 s8.1), so later rounds are limited by congestion window only.
        cw = cfg.initcwnd * cfg.quic_payload
        first = min(limit, cw)
        sent, rounds = first, 1
        while sent < server_bytes:
            cw *= 2; sent += cw; rounds += 1
        extra = rounds - 1
        out.update(client_packets=client_pkts, client_bytes=client_bytes, server_bytes=server_bytes,
                   amplification_limit=limit, extra_rtts=extra,
                   reason=("blocked by 3x amplification limit" if extra and limit < cfg.initcwnd * cfg.quic_payload
                           else "exceeds initial congestion window" if extra else "fits"),
                   handshake_rtts=1 + extra)
    else:
        raise ValueError("transport must be tcp or quic")
    out["time_ms"] = out["handshake_rtts"] * cfg.rtt_ms
    return out
