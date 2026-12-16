"""An officer: the only place a secret-key share ever lives.

Everything an officer sends to anyone else is returned from a method; the secret
key share itself never leaves the object. This mirrors the threat model in
Section III: the coordinator and the other officers only see public keys,
ciphertexts and partial decryptions.
"""

from __future__ import annotations


class Officer:
    def __init__(self, officer_id: int, cc):
        if officer_id < 1:
            raise ValueError("officer ids start at 1 (OpenFHE's Shamir sharing is 1-based)")
        self.id = officer_id
        self._cc = cc
        self._secret_share = None
        self._held_backup_shares: dict[int, object] = {}  # owner id -> share of that owner's key

    # ---------------------------------------------------------------- key setup
    def keygen_step(self, previous_public_key=None):
        """Create this officer's secret share and extend the joint public key.

        The first officer starts a fresh key pair; each later officer builds on the
        previous officer's public key, so the last public key encrypts to the sum of
        all secret shares.
        """
        if previous_public_key is None:
            key_pair = self._cc.KeyGen()
        else:
            key_pair = self._cc.MultipartyKeyGen(previous_public_key)
        self._secret_share = key_pair.secretKey
        return key_pair.publicKey

    def mult_key_contribution(self, first_contribution=None):
        """Round 1 of the joint relinearization key (needed for ciphertext multiplication)."""
        if first_contribution is None:
            return self._cc.KeySwitchGen(self._secret_share, self._secret_share)
        return self._cc.MultiKeySwitchGen(self._secret_share, self._secret_share, first_contribution)

    def mult_key_finalize(self, combined_key, key_tag):
        """Round 2 of the joint relinearization key."""
        return self._cc.MultiMultEvalKey(self._secret_share, combined_key, key_tag)

    # -------------------------------------------------------- key-share backup
    def make_backup_shares(self, n_officers: int, recovery_threshold: int) -> dict:
        """Shamir-share this officer's secret share so others can stand in for it.

        Returns {holder_id: share}. Each share is sent to the officer with that id.
        """
        return self._cc.ShareKeys(self._secret_share, n_officers, recovery_threshold, self.id, "shamir")

    def store_backup_share(self, owner_id: int, share) -> None:
        self._held_backup_shares[owner_id] = share

    def release_backup_share(self, owner_id: int):
        """Hand over the share this officer holds of another officer's key."""
        return self._held_backup_shares[owner_id]

    # ------------------------------------------------------------------ voting
    def cast_ballot(self, public_key, vote: int, slots: int):
        """Encrypt a vote (1 = approve, 0 = deny), copied into every check slot.

        No validation happens here on purpose: a dishonest officer can encrypt any
        value, which is exactly the attack studied in Section VI.
        """
        plaintext = self._cc.MakePackedPlaintext([int(vote)] * slots)
        return self._cc.Encrypt(public_key, plaintext)

    # -------------------------------------------------------------- decryption
    def partial_decrypt(self, ciphertext, lead: bool):
        """Release this officer's partial decryption of the final result only."""
        if lead:
            return self._cc.MultipartyDecryptLead([ciphertext], self._secret_share)[0]
        return self._cc.MultipartyDecryptMain([ciphertext], self._secret_share)[0]
