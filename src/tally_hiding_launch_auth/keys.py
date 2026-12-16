"""Joint key generation and key-share recovery (Section III-C, Section V-B)."""

from __future__ import annotations

from openfhe import PrivateKey


def joint_keygen(cc, officers):
    """Run the joint key generation and return the committee's public key.

    No party ever holds the full secret key: it is the sum of the officers' shares.
    The relinearization key that ciphertext multiplication needs is built the same
    way, in two rounds.
    """
    public_key = None
    for officer in officers:
        public_key = officer.keygen_step(public_key)
    key_tag = public_key.GetKeyTag()

    first = officers[0].mult_key_contribution()
    combined = first
    for officer in officers[1:]:
        combined = cc.MultiAddEvalKeys(combined, officer.mult_key_contribution(first), key_tag)

    parts = [officer.mult_key_finalize(combined, key_tag) for officer in officers]
    final = parts[-1]
    for part in reversed(parts[:-1]):
        final = cc.MultiAddEvalMultKeys(part, final, key_tag)
    cc.InsertEvalMultKey([final])
    return public_key


def distribute_backup_shares(officers, recovery_threshold: int) -> None:
    """At setup time, every officer Shamir-shares its key share with the others."""
    n = len(officers)
    by_id = {o.id: o for o in officers}
    for owner in officers:
        for holder_id, share in owner.make_backup_shares(n, recovery_threshold).items():
            by_id[holder_id].store_backup_share(owner.id, share)


def recover_key_share(cc, missing_id: int, present_officers, n_officers: int, recovery_threshold: int):
    """Rebuild an absent officer's secret-key share from the backup shares.

    WARNING: the rebuilt share exists in full on whichever machine runs this
    function. That machine can then act as the missing officer in every future
    decision, which is the single point of failure discussed in Section V-B.
    """
    shares = {}
    for officer in present_officers:
        if officer.id != missing_id:
            shares[officer.id] = officer.release_backup_share(missing_id)
        if len(shares) == recovery_threshold:
            break
    if len(shares) < recovery_threshold:
        raise RuntimeError(
            f"need {recovery_threshold} backup shares to recover officer {missing_id}, got {len(shares)}"
        )
    recovered = PrivateKey(cc)
    cc.RecoverSharedKey(recovered, shares, n_officers, recovery_threshold, "shamir")
    return recovered
