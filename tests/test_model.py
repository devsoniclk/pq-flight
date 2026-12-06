import unittest
from pq_flight import Config, budget
from pq_flight.cli import main


class T(unittest.TestCase):
    def test_classical_fits(self):
        r = budget(Config(kem="x25519", leaf="ecdsa-p256", chain=["ecdsa-p256", "ecdsa-p256"]))
        self.assertEqual(r["extra_rtts"], 0)
        self.assertLess(r["server_wire"], 4000)

    def test_slh_dsa_chain_costs_rtts(self):
        r = budget(Config(leaf="ml-dsa-44", chain=["slh-dsa-128s", "slh-dsa-128s"]))
        self.assertGreater(r["server_wire"], 14600)
        self.assertGreaterEqual(r["extra_rtts"], 1)

    def test_monotone_in_signature_size(self):
        a = budget(Config(leaf="ml-dsa-44", chain=["ml-dsa-44"] * 2))["server_wire"]
        b = budget(Config(leaf="ml-dsa-65", chain=["ml-dsa-65"] * 2))["server_wire"]
        self.assertLess(a, b)

    def test_compression_shrinks(self):
        a = budget(Config(compression=1.0))["server_wire"]
        b = budget(Config(compression=0.8))["server_wire"]
        self.assertLess(b, a)

    def test_quic_amplification(self):
        r = budget(Config(transport="quic", leaf="ml-dsa-65", chain=["ml-dsa-65"] * 2))
        self.assertEqual(r["amplification_limit"], 3 * r["client_bytes"])
        self.assertGreaterEqual(r["extra_rtts"], 1)
        self.assertIn("amplification", r["reason"])

    def test_hybrid_kem_bigger_client_hello(self):
        a = budget(Config(kem="x25519"))["client_hello"]
        b = budget(Config(kem="x25519mlkem768"))["client_hello"]
        self.assertEqual(b - a, 1216 - 32)

    def test_bad_alg(self):
        with self.assertRaises(ValueError):
            budget(Config(leaf="nope"))

    def test_cli_gate(self):
        self.assertEqual(main(["budget", "--leaf", "ecdsa-p256", "--chain", "ecdsa-p256,ecdsa-p256",
                               "--kem", "x25519", "--max-extra-rtts", "0"]), 0)
        self.assertEqual(main(["budget", "--chain", "slh-dsa-128f,slh-dsa-128f", "--max-extra-rtts", "0"]), 1)


if __name__ == "__main__":
    unittest.main()
