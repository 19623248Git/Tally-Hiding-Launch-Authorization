"""One authorization committee and its decision rounds (Section IV).

Roles
-----
* Officers (officer.py) hold secret-key shares, cast encrypted ballots and release
  partial decryptions of the final result only.
* The coordinator is this class. It holds no secrets: it relays public keys,
  adds up ballots, evaluates the policy polynomial and combines partial
  decryptions. In a deployment it would be an untrusted server.

Everything runs in one Python process, so the timings measure computation, not
network delay.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from openfhe import BINARY, Serialize, SerializeEvalMultKeyString

from . import validity
from .context import DEFAULT_CHECK_SLOTS, PLAINTEXT_MODULUS, make_context
from .keys import distribute_backup_shares, joint_keygen, recover_key_share
from .officer import Officer
from .policy import constant_plaintexts, evaluate_encrypted, threshold_coefficients


@dataclass
class Decision:
    outcome: str  # validity.LAUNCH, validity.NO_LAUNCH or validity.ABORT
    slot_values: list[int]
    timings: dict = field(default_factory=dict)  # seconds per phase


class AuthorizationSession:
    def __init__(
        self,
        n_officers: int,
        threshold: int,
        *,
        recovery_threshold: int | None = None,
        check_slots: int = DEFAULT_CHECK_SLOTS,
        validity_check: bool = True,
        noise_flooding: bool = True,
    ):
        self.n = n_officers
        self.threshold = threshold
        self.slots = check_slots
        self.validity_check = validity_check
        self.recovery_threshold = recovery_threshold
        self.setup_timings = {}

        start = time.perf_counter()
        self.cc, self.info = make_context(n_officers, noise_flooding=noise_flooding)
        self.setup_timings["context"] = time.perf_counter() - start

        self.officers = [Officer(i + 1, self.cc) for i in range(n_officers)]
        start = time.perf_counter()
        self.public_key = joint_keygen(self.cc, self.officers)
        self.setup_timings["joint_keygen"] = time.perf_counter() - start

        if recovery_threshold is not None:
            start = time.perf_counter()
            distribute_backup_shares(self.officers, recovery_threshold)
            self.setup_timings["backup_shares"] = time.perf_counter() - start

        self.coeffs = threshold_coefficients(n_officers, threshold, PLAINTEXT_MODULUS)
        self._coeff_plaintexts = constant_plaintexts(self.cc, self.coeffs, PLAINTEXT_MODULUS)

    # ------------------------------------------------------------- one round
    def collect_ballots(self, votes):
        if len(votes) != self.n:
            raise ValueError(f"expected {self.n} votes, got {len(votes)}")
        return [o.cast_ballot(self.public_key, v, self.slots) for o, v in zip(self.officers, votes)]

    def evaluate(self, ballots):
        tally = ballots[0]
        for ballot in ballots[1:]:
            tally = self.cc.EvalAdd(tally, ballot)
        result = evaluate_encrypted(self.cc, tally, self._coeff_plaintexts)
        if self.validity_check:
            result = self.cc.EvalAdd(result, validity.validity_term(self.cc, ballots, self.slots))
        return result

    def partial_decryptions(self, result, offline=()):
        """Partial decryptions from every officer; absent officers are recovered."""
        partials = []
        present = [o for o in self.officers if o.id not in offline]
        for index, officer in enumerate(self.officers):
            lead = index == 0
            if officer.id not in offline:
                partials.append(officer.partial_decrypt(result, lead))
                continue
            if self.recovery_threshold is None:
                raise RuntimeError(f"officer {officer.id} is offline and no key-share backups exist")
            stand_in = recover_key_share(self.cc, officer.id, present, self.n, self.recovery_threshold)
            if lead:
                partials.append(self.cc.MultipartyDecryptLead([result], stand_in)[0])
            else:
                partials.append(self.cc.MultipartyDecryptMain([result], stand_in)[0])
        return partials

    def combine(self, partials) -> list[int]:
        plaintext = self.cc.MultipartyDecryptFusion(partials)
        plaintext.SetLength(self.slots)
        return list(plaintext.GetPackedValue())

    def run(self, votes, offline=()) -> Decision:
        """Full round: ballots -> evaluation -> partial decryptions -> decision."""
        t = {}
        start = time.perf_counter()
        ballots = self.collect_ballots(votes)
        t["encrypt_all"] = time.perf_counter() - start

        start = time.perf_counter()
        result = self.evaluate(ballots)
        t["evaluate"] = time.perf_counter() - start

        start = time.perf_counter()
        partials = self.partial_decryptions(result, offline)
        t["partial_decrypt_all"] = time.perf_counter() - start

        start = time.perf_counter()
        slot_values = self.combine(partials)
        t["combine"] = time.perf_counter() - start

        t["total"] = sum(t.values())
        t["encrypt_per_officer"] = t["encrypt_all"] / self.n
        t["partial_decrypt_per_officer"] = t["partial_decrypt_all"] / self.n
        return Decision(validity.interpret(slot_values), slot_values, t)

    # ------------------------------------------------------------- reporting
    def message_sizes(self) -> dict:
        """Serialized sizes in bytes of what travels between parties."""
        ballot = self.collect_ballots([1] * self.n)[0]
        result = self.evaluate(self.collect_ballots([1] * self.n))
        partial = self.officers[1].partial_decrypt(result, lead=False)
        return {
            "public_key_bytes": len(Serialize(self.public_key, BINARY)),
            "relin_key_bytes": len(SerializeEvalMultKeyString(BINARY, self.public_key.GetKeyTag())),
            "ballot_bytes": len(Serialize(ballot, BINARY)),
            "result_bytes": len(Serialize(result, BINARY)),
            "partial_decryption_bytes": len(Serialize(partial, BINARY)),
        }
