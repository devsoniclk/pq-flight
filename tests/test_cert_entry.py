from pq_flight.model import ALGS, cert_entry


def test_the_certificate_size_follows_the_subject_key_and_the_issuer_signature():
    spki, _ = ALGS["ecdsa-p256"]
    _, sig = ALGS["ecdsa-p256"]
    # fixed certificate fields, plus the subject key, plus the issuer's signature
    assert cert_entry("ecdsa-p256", "ecdsa-p256") == 3 + (380 + spki + sig + 12) + 2


def test_a_larger_subject_key_makes_a_larger_certificate():
    assert cert_entry("rsa-4096", "ecdsa-p256") > cert_entry("ecdsa-p256", "ecdsa-p256")


def test_a_larger_issuer_signature_makes_a_larger_certificate():
    assert cert_entry("ecdsa-p256", "rsa-4096") > cert_entry("ecdsa-p256", "ecdsa-p256")


def test_a_post_quantum_chain_certificate_is_far_larger_than_a_classical_one():
    classical = cert_entry("ecdsa-p256", "ecdsa-p256")
    post_quantum = cert_entry("ml-dsa-65", "ml-dsa-65")
    assert post_quantum - classical > 4000
