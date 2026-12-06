import argparse, json, sys
from .model import ALGS, KEMS, Config, budget


def _fmt(cfg, r):
    lines = [f"kem {cfg.kem} · leaf {cfg.leaf} · issuers {' > '.join(cfg.chain)} · {cfg.transport}"]
    lines.append(f"ClientHello        {r['client_hello']:>7} B")
    for k, v in r["server_parts"].items():
        lines.append(f"{k:<18} {v:>7} B")
    lines.append(f"server flight wire {r['server_wire']:>7} B")
    lines.append(f"extra round trips  {r['extra_rtts']:>7}   ({r['reason']})")
    lines.append(f"handshake          {r['handshake_rtts']:>7} RTT  ≈ {r['time_ms']:.0f} ms at {cfg.rtt_ms:.0f} ms RTT")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(prog="pq-flight", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("budget", help="size one handshake")
    b.add_argument("--kem", default="x25519mlkem768")
    b.add_argument("--leaf", default="ml-dsa-44")
    b.add_argument("--chain", default="ml-dsa-44,ml-dsa-44", help="issuer algorithms, leaf issuer first, root last")
    b.add_argument("--scts", type=int, default=2)
    b.add_argument("--sct-alg", default="ecdsa-p256")
    b.add_argument("--ocsp", type=int, default=0)
    b.add_argument("--compression", type=float, default=1.0)
    b.add_argument("--transport", choices=["tcp", "quic"], default="tcp")
    b.add_argument("--initcwnd", type=int, default=10)
    b.add_argument("--mss", type=int, default=1460)
    b.add_argument("--rtt", type=float, default=50.0)
    b.add_argument("--max-extra-rtts", type=int, default=None, help="exit 1 if exceeded (CI gate)")
    b.add_argument("--json", action="store_true")
    m = sub.add_parser("matrix", help="compare leaf/issuer algorithm pairs")
    m.add_argument("--algs", default="ecdsa-p256,ml-dsa-44,ml-dsa-65,fn-dsa-512,slh-dsa-128s")
    m.add_argument("--transport", choices=["tcp", "quic"], default="tcp")
    m.add_argument("--kem", default="x25519mlkem768")
    m.add_argument("--initcwnd", type=int, default=10)
    sub.add_parser("algs", help="list known algorithms")
    a = p.parse_args(argv)
    try:
        if a.cmd == "algs":
            for k, (pk, s) in ALGS.items():
                print(f"sig  {k:<14} spki {pk:>7} B  sig {s:>6} B")
            for k, (c, s) in KEMS.items():
                print(f"kem  {k:<18} client {c:>5} B  server {s:>5} B")
            return 0
        if a.cmd == "matrix":
            algs = a.algs.split(",")
            print(f"{'leaf/issuers':<14}" + "".join(f"{x:>14}" for x in algs) + "   (server bytes / extra RTT)")
            for leaf in algs:
                row = f"{leaf:<14}"
                for iss in algs:
                    r = budget(Config(kem=a.kem, leaf=leaf, chain=[iss, iss], transport=a.transport, initcwnd=a.initcwnd))
                    row += f"{r['server_wire']:>9} /{r['extra_rtts']:>2}"
                    row += " "
                print(row)
            return 0
        cfg = Config(kem=a.kem, leaf=a.leaf, chain=a.chain.split(","), scts=a.scts, sct_alg=a.sct_alg,
                     ocsp_staple=a.ocsp, compression=a.compression, transport=a.transport,
                     initcwnd=a.initcwnd, mss=a.mss, rtt_ms=a.rtt)
        r = budget(cfg)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr); return 2
    print(json.dumps(r, indent=2) if a.json else _fmt(cfg, r))
    if a.max_extra_rtts is not None and r["extra_rtts"] > a.max_extra_rtts:
        print(f"FAIL: {r['extra_rtts']} extra RTTs > {a.max_extra_rtts}", file=sys.stderr); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
