# pq-flight

Byte-accurate budget for post-quantum TLS 1.3 handshakes. Pick a key exchange, a leaf key and the signature algorithms up the certificate chain, and pq-flight tells you how big the server's first flight is, how many packets it takes, and whether TCP slow start or the QUIC 3x anti-amplification limit costs you an extra round trip.

Post-quantum signatures are 10 to 100 times larger than ECDSA. A certificate chain that used to fit in one round trip can now spill past the initial congestion window (RFC 6928) or, on QUIC, past the 3x amplification limit before the client's address is validated (RFC 9000 section 8.1). Each spill is a full extra round trip on every new connection.

```
pip install .
pq-flight matrix                       # leaf x issuer table: server bytes / extra RTTs
pq-flight budget --leaf ml-dsa-44 --chain ml-dsa-65,ml-dsa-65 --transport quic
pq-flight budget --chain slh-dsa-128s,slh-dsa-128s --max-extra-rtts 0   # CI gate, exits 1
pq-flight algs
```

Options cover SCT count and algorithm, OCSP stapling, RFC 8879 certificate compression ratio, MSS, initcwnd and RTT. `--json` for machine output.

## Model and limits

Sizes for ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Falcon, hybrid X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem) and NIST round 2 additional signatures are built in; certificate fixed fields default to 380 bytes. Falcon and ECDSA signatures vary in length, so typical values are used. This is a planning model, not a packet capture: verify final numbers against your own stack.

## Related work

Several 2024 to 2026 papers measure this effect (for example NIST PQC conference papers on ML-DSA in TLS and arXiv 2604.24869 on chain size and time to first byte). They report measurements; pq-flight is the reusable calculator and CI gate, which we could not find packaged elsewhere.

MIT licensed. No dependencies.
