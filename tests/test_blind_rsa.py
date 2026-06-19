import unittest

from blind_rsa import (
    blind,
    generate_keys,
    hash_message,
    sign_blinded,
    transcript_is_consistent,
    unblind,
    verify,
)


class BlindRSATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.public_key, cls.private_key = generate_keys(1024)

    def test_blind_path_matches_direct_rsa(self) -> None:
        message_rep = hash_message(b"test report", self.public_key[1])
        blinded_message, r = blind(message_rep, self.public_key)
        blinded_signature = sign_blinded(blinded_message, self.private_key)
        signature = unblind(blinded_signature, r, self.public_key)

        self.assertTrue(verify(message_rep, signature, self.public_key))
        direct = pow(message_rep, self.private_key[0], self.private_key[1])
        self.assertEqual(signature, direct)

    def test_modified_report_fails(self) -> None:
        original = hash_message(b"original", self.public_key[1])
        modified = hash_message(b"modified", self.public_key[1])
        blinded_message, r = blind(original, self.public_key)
        signature = unblind(
            sign_blinded(blinded_message, self.private_key),
            r,
            self.public_key,
        )
        self.assertFalse(verify(modified, signature, self.public_key))

    def test_cross_transcript_consistency(self) -> None:
        finals = []
        transcripts = []
        for index in range(3):
            message_rep = hash_message(f"report-{index}".encode(), self.public_key[1])
            blinded_message, r = blind(message_rep, self.public_key)
            blinded_signature = sign_blinded(blinded_message, self.private_key)
            signature = unblind(blinded_signature, r, self.public_key)
            transcripts.append((blinded_message, blinded_signature))
            finals.append((message_rep, signature))

        for blinded_message, blinded_signature in transcripts:
            for message_rep, signature in finals:
                self.assertTrue(
                    transcript_is_consistent(
                        blinded_message,
                        blinded_signature,
                        message_rep,
                        signature,
                        self.public_key,
                    )
                )


if __name__ == "__main__":
    unittest.main()
