"""Three-party whistleblowing simulation using textbook RSA blind signatures."""
from __future__ import annotations

from dataclasses import dataclass, field

from blind_rsa import (
    PrivateKey,
    PublicKey,
    blind,
    generate_keys,
    hash_message,
    sign_blinded,
    unblind,
    verify,
)


@dataclass
class Authority:
    """Authenticates members and signs only blinded representatives."""

    bits: int = 2048
    public_key: PublicKey = field(init=False)
    _private_key: PrivateKey = field(init=False, repr=False)
    members: set[str] = field(default_factory=set)
    signed_log: list[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.public_key, self._private_key = generate_keys(self.bits)

    def register_member(self, member_id: str) -> None:
        if not member_id:
            raise ValueError("member_id must not be empty")
        self.members.add(member_id)

    def sign_request(self, member_id: str, blinded_message: int) -> int:
        if member_id not in self.members:
            raise PermissionError("The requester is not an eligible member.")
        self.signed_log.append(blinded_message)
        return sign_blinded(blinded_message, self._private_key)


@dataclass
class Whistleblower:
    """Hashes, blinds, unblinds, and locally verifies a report."""

    member_id: str
    authority_public_key: PublicKey
    _message_rep: int | None = field(default=None, init=False, repr=False)
    _r: int | None = field(default=None, init=False, repr=False)

    def prepare(self, report: bytes) -> int:
        _, n = self.authority_public_key
        self._message_rep = hash_message(report, n)
        blinded_message, self._r = blind(
            self._message_rep,
            self.authority_public_key,
        )
        return blinded_message

    def finalize(self, blinded_signature: int) -> int:
        if self._r is None or self._message_rep is None:
            raise RuntimeError("prepare() must be called before finalize()")

        signature = unblind(
            blinded_signature,
            self._r,
            self.authority_public_key,
        )
        if not verify(self._message_rep, signature, self.authority_public_key):
            raise ValueError("The unblinded signature failed local verification")

        # The random factor is no longer needed after successful verification.
        self._r = None
        return signature


@dataclass(frozen=True)
class Receiver:
    """Verifies the final report without learning the member identity."""

    authority_public_key: PublicKey

    def check(self, report: bytes, signature: int) -> bool:
        _, n = self.authority_public_key
        message_rep = hash_message(report, n)
        return verify(message_rep, signature, self.authority_public_key)


def demo() -> None:
    authority = Authority(bits=2048)
    authority.register_member("employee-123")

    reporter = Whistleblower("employee-123", authority.public_key)
    receiver = Receiver(authority.public_key)

    report = b"Suspected misuse of operating funds in the finance division."

    blinded_message = reporter.prepare(report)
    blinded_signature = authority.sign_request(
        reporter.member_id,
        blinded_message,
    )
    signature = reporter.finalize(blinded_signature)

    print("Valid report accepted:", receiver.check(report, signature))
    print(
        "Modified report accepted:",
        receiver.check(report + b" Modified.", signature),
    )

    outsider = Whistleblower("outsider-999", authority.public_key)
    outsider_request = outsider.prepare(b"Unauthorised report")
    try:
        authority.sign_request(outsider.member_id, outsider_request)
    except PermissionError as error:
        print("Outsider request rejected:", error)


if __name__ == "__main__":
    demo()
