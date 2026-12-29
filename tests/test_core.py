"""Tests for the FTE engine and frame codec in fte.core."""

import os
import unittest

import fte
from fte._frame import (
    bytes_to_rank,
    capacity_plaintext_limit,
    frame_rank_limit,
    rank_offset,
    rank_to_bytes,
)


KEY = bytes(range(32))


class HexFormat:
    """A tiny dependency-free ranked string format for unit tests."""

    def rank(self, value: str) -> int:
        return int(value, 16)

    def unrank(self, index: int) -> str:
        return format(index, "x")


class Tests(unittest.TestCase):
    def test_structural_format_conformance(self):
        self.assertIsInstance(HexFormat(), fte.RankedFormat)

    def test_roundtrip(self):
        cipher = fte.FTE(output_format=HexFormat(), key=KEY)

        for plaintext in (b"", b"x", b"hello", b"embedded\x00zero"):
            covertext = cipher.encrypt(plaintext)
            self.assertIsInstance(covertext, str)
            self.assertEqual(cipher.decrypt(covertext), plaintext)

    def test_shortlex_byte_ranking_preserves_length_and_zeroes(self):
        values = (
            b"",
            b"\x00",
            b"\x00\x00",
            b"\x00\x01",
            b"\xff",
            bytes(range(256)),
        )

        ranks = [bytes_to_rank(value) for value in values]

        self.assertEqual(len(set(ranks)), len(values))
        for value, rank in zip(values, ranks, strict=True):
            self.assertEqual(rank_to_bytes(rank), value)
        for rank in range(10_000):
            self.assertEqual(bytes_to_rank(rank_to_bytes(rank)), rank)

    def test_invalid_plaintext(self):
        cipher = fte.FTE(output_format=HexFormat(), key=KEY)

        with self.assertRaises(TypeError):
            cipher.encrypt("not bytes")

    def test_constructor_validates_format_and_key(self):
        class NonCallableFormat:
            rank = 1
            unrank = 2

        with self.assertRaises(TypeError):
            fte.FTE(output_format=object(), key=KEY)
        with self.assertRaises(TypeError):
            fte.FTE(output_format=NonCallableFormat(), key=KEY)
        with self.assertRaises(TypeError):
            fte.FTE(output_format=HexFormat, key=KEY)
        with self.assertRaises(ValueError):
            fte.FTE(output_format=HexFormat(), key=b"short")
        with self.assertRaises(TypeError):
            fte.FTE(output_format=HexFormat(), key="not bytes")
        with self.assertRaises(ValueError):
            fte.FTE(output_format=HexFormat(), key=KEY, max_plaintext_bytes=-1)
        with self.assertRaises(ValueError):
            fte.FTE(output_format=HexFormat(), key=KEY, max_plaintext_bytes=True)
        with self.assertRaises(ValueError):
            fte.FTE(
                output_format=HexFormat(),
                key=KEY,
                max_plaintext_bytes=1 << 32,
            )

        class InvalidCardinality(HexFormat):
            cardinality = True

        with self.assertRaises(fte.FormatContractError):
            fte.FTE(output_format=InvalidCardinality(), key=KEY)

    def test_plaintext_and_rank_resource_limit(self):
        cipher = fte.FTE(
            output_format=HexFormat(),
            key=KEY,
            max_plaintext_bytes=4,
        )

        self.assertEqual(cipher.max_plaintext_bytes, 4)
        self.assertEqual(cipher.decrypt(cipher.encrypt(b"1234")), b"1234")
        with self.assertRaises(fte.MessageTooLargeError):
            cipher.encrypt(b"12345")

        oversized_rank = rank_offset(cipher._max_frame_bytes + 1)
        oversized = cipher.output_format.unrank(oversized_rank)
        with self.assertRaises(fte.InvalidCovertextError):
            cipher.decrypt(oversized)

        excessive_bits = cipher.output_format.unrank(
            1 << (8 * cipher._max_frame_bytes + 1)
        )
        with self.assertRaises(fte.InvalidCovertextError):
            cipher.decrypt(excessive_bits)

    def test_finite_format_derives_max_plaintext_from_capacity(self):
        # A finite format below the 1 MiB default lowers the effective limit
        # to its own capacity.
        fmt = fte.RegexFormat(r"^[0-9a-f]+$", length=96)
        cipher = fte.FTE(output_format=fmt, key=KEY)
        limit = cipher.max_plaintext_bytes
        self.assertEqual(
            limit,
            capacity_plaintext_limit(
                fmt.cardinality, fte.FTE._CIPHERTEXT_EXPANSION
            ),
        )
        self.assertLess(limit, fte.FTE._DEFAULT_MAX_PLAINTEXT_BYTES)
        # The derived limit is exact: `limit` bytes fit, one more overflows.
        self.assertEqual(
            cipher.decrypt(cipher.encrypt(b"x" * limit)), b"x" * limit
        )
        with self.assertRaises(fte.FormatCapacityError):
            cipher.encrypt(b"x" * (limit + 1))

    def test_unbounded_format_uses_default_ceiling(self):
        cipher = fte.FTE(output_format=HexFormat(), key=KEY)
        self.assertEqual(
            cipher.max_plaintext_bytes, fte.FTE._DEFAULT_MAX_PLAINTEXT_BYTES
        )

    def test_finite_capacity_above_default_keeps_resource_ceiling(self):
        ceiling = 1 << 20
        capacity = ceiling + 1

        class LargeHexFormat(HexFormat):
            cardinality = frame_rank_limit(
                capacity + 1 + fte.FTE._CIPHERTEXT_EXPANSION
            )

        fmt = LargeHexFormat()
        cipher = fte.FTE(output_format=fmt, key=KEY)
        self.assertEqual(cipher.max_plaintext_bytes, ceiling)
        plaintext = b"x" * capacity
        with self.assertRaises(fte.MessageTooLargeError):
            cipher.encrypt(plaintext)

        raised = fte.FTE(output_format=fmt, key=KEY, max_plaintext_bytes=capacity)
        self.assertEqual(raised.max_plaintext_bytes, capacity)
        self.assertEqual(raised.decrypt(raised.encrypt(plaintext)), plaintext)

    def test_explicit_max_tightens_finite_format(self):
        # An explicit value lowers the ceiling below the format's capacity and
        # is reported as a resource limit, not a capacity error.
        cipher = fte.FTE(
            output_format=fte.RegexFormat(r"^[0-9a-f]+$", length=96),
            key=KEY,
            max_plaintext_bytes=5,
        )
        self.assertEqual(cipher.max_plaintext_bytes, 5)
        self.assertEqual(cipher.decrypt(cipher.encrypt(b"12345")), b"12345")
        with self.assertRaises(fte.MessageTooLargeError):
            cipher.encrypt(b"123456")

    def test_finite_format_too_small_is_rejected_at_construction(self):
        # length=8 hex holds 16**8 == 2**32 values, far too few for the 29-byte
        # authenticated frame (1 version byte + 12-byte nonce + 16-byte tag),
        # so the format cannot hold even an empty message and building an FTE
        # around it fails fast.
        with self.assertRaises(fte.FormatCapacityError):
            fte.FTE(output_format=fte.RegexFormat(r"^[0-9a-f]+$", length=8), key=KEY)

    def test_finite_format_capacity_zero_allows_only_empty(self):
        # length=58 hex holds exactly enough for the empty-message frame.
        cipher = fte.FTE(output_format=fte.RegexFormat(r"^[0-9a-f]+$", length=58), key=KEY)
        self.assertEqual(cipher.max_plaintext_bytes, 0)
        self.assertEqual(cipher.decrypt(cipher.encrypt(b"")), b"")
        with self.assertRaises(fte.FormatCapacityError):
            cipher.encrypt(b"x")

    def test_capacity_plaintext_limit_matches_bruteforce(self):
        exp = fte.FTE._CIPHERTEXT_EXPANSION

        def brute(cardinality):
            frame = 1 + exp
            if cardinality < frame_rank_limit(frame):
                return -1
            while cardinality >= frame_rank_limit(frame + 1):
                frame += 1
            return frame - 1 - exp

        cardinalities = [
            1,
            frame_rank_limit(1 + exp) - 1,
            frame_rank_limit(1 + exp),
            16 ** 8,
            16 ** 65,
            16 ** 96,
            26 ** 128,
            2 ** 1000,
            2 ** 5000,
        ]
        for cardinality in cardinalities:
            self.assertEqual(
                capacity_plaintext_limit(cardinality, exp), brute(cardinality)
            )

    def test_frame_preserves_leading_zero_bytes(self):
        framed = b"\x01\x00\x00" + b"e" * 30
        self.assertEqual(rank_to_bytes(bytes_to_rank(framed)), framed)

    def test_decode_rejects_unframed_rank(self):
        cipher = fte.FTE(output_format=HexFormat(), key=KEY)

        with self.assertRaises(fte.InvalidCovertextError):
            cipher.decrypt("02")
        with self.assertRaises(fte.InvalidCovertextError):
            cipher.decrypt("01")

        ciphertext = cipher._encrypter.encrypt(b"hello")
        wrong_version = cipher.output_format.unrank(
            bytes_to_rank(b"\x02" + ciphertext)
        )
        with self.assertRaises(fte.InvalidCovertextError):
            cipher.decrypt(wrong_version)

    def test_decode_rejects_trailing_ciphertext(self):
        cipher = fte.FTE(output_format=HexFormat(), key=KEY)
        ciphertext = cipher._encrypter.encrypt(b"hello") + b"trailing"
        index = bytes_to_rank(b"\x01" + ciphertext)
        covertext = cipher.output_format.unrank(index)

        with self.assertRaises(fte.InvalidCovertextError):
            cipher.decrypt(covertext)

    def test_decrypt_errors_carry_no_pre_mac_detail(self):
        # Backend errors must not chain into the public exception.
        cipher = fte.FTE(output_format=HexFormat(), key=KEY)
        ciphertext = cipher._encrypter.encrypt(b"hello")

        for damaged in (ciphertext[:-1], ciphertext + b"x"):
            covertext = cipher.output_format.unrank(bytes_to_rank(b"\x01" + damaged))
            with self.assertRaises(fte.InvalidCovertextError) as caught:
                cipher.decrypt(covertext)
            self.assertEqual(str(caught.exception), "invalid covertext")
            self.assertIsNone(caught.exception.__cause__)
            self.assertIsNone(caught.exception.__context__)

    def test_decode_rejects_invalid_rank_type(self):
        class BadFormat:
            def rank(self, value):
                return True

            def unrank(self, index):
                return "unused"

        cipher = fte.FTE(output_format=BadFormat(), key=KEY)

        with self.assertRaises(fte.FormatContractError):
            cipher.decrypt("anything")

    def test_backend_failures_are_normalized(self):
        class FullFormat(HexFormat):
            def unrank(self, index):
                raise IndexError("full")

        class RejectingFormat(HexFormat):
            def rank(self, value):
                raise ValueError("not a member")

        with self.assertRaises(fte.FormatCapacityError) as capacity:
            fte.FTE(output_format=FullFormat(), key=KEY).encrypt(b"hello")
        self.assertIsInstance(capacity.exception.__cause__, IndexError)

        with self.assertRaises(fte.InvalidCovertextError) as invalid:
            fte.FTE(output_format=RejectingFormat(), key=KEY).decrypt("anything")
        self.assertIsInstance(invalid.exception.__cause__, ValueError)

    def test_finite_capacity_is_preflighted_at_exact_boundary(self):
        frame_length = 1 + fte.FTE._CIPHERTEXT_EXPANSION
        required_cardinality = frame_rank_limit(frame_length)

        class ExactFiniteHex(HexFormat):
            cardinality = required_cardinality

        class TooSmallFiniteHex(HexFormat):
            cardinality = required_cardinality - 1

        exact = fte.FTE(output_format=ExactFiniteHex(), key=KEY)
        self.assertEqual(exact.decrypt(exact.encrypt(b"")), b"")

        with self.assertRaises(fte.FormatCapacityError):
            fte.FTE(output_format=TooSmallFiniteHex(), key=KEY).encrypt(b"")

        out_of_range = ExactFiniteHex().unrank(required_cardinality)
        with self.assertRaises(fte.InvalidCovertextError):
            exact.decrypt(out_of_range)

    def test_wrong_key_is_invalid_covertext(self):
        sender = fte.FTE(output_format=HexFormat(), key=KEY)
        receiver = fte.FTE(output_format=HexFormat(), key=bytes(reversed(KEY)))

        with self.assertRaises(fte.InvalidCovertextError):
            receiver.decrypt(sender.encrypt(b"hello"))

    def test_format_property_is_read_only(self):
        cipher = fte.FTE(output_format=HexFormat(), key=KEY)

        with self.assertRaises(AttributeError):
            cipher.output_format = HexFormat()

    def test_roundtrip_over_varied_sizes(self):
        cipher = fte.FTE(output_format=HexFormat(), key=KEY, max_plaintext_bytes=2048)

        for length in list(range(0, 260)) + [512, 1024, 2048]:
            plaintext = os.urandom(length)
            self.assertEqual(cipher.decrypt(cipher.encrypt(plaintext)), plaintext)

    def test_cross_endpoint_roundtrip(self):
        # Two independently constructed instances must interoperate: the wire
        # format is a contract between separate sender and receiver processes.
        sender = fte.FTE(output_format=HexFormat(), key=KEY)
        receiver = fte.FTE(output_format=HexFormat(), key=KEY)

        for plaintext in (b"", b"x", b"hello", os.urandom(64)):
            self.assertEqual(receiver.decrypt(sender.encrypt(plaintext)), plaintext)

    def test_bytes_output_rejects_oversized_covertext_cheaply(self):
        cipher = fte.FTE(output_format=fte.BytesFormat(), key=bytes(32))

        junk = b"\x00" * (cipher.max_plaintext_bytes + 1000)
        with self.assertRaises(fte.InvalidCovertextError):
            cipher.decrypt(junk)
        # The size guard accepts a bytearray covertext as well.
        with self.assertRaises(fte.InvalidCovertextError):
            cipher.decrypt(bytearray(junk))
        # Non-bytes covertexts still fail through the format's rank().
        with self.assertRaises(fte.InvalidCovertextError):
            cipher.decrypt("not bytes")
        for plaintext in (b"", b"hello", os.urandom(64)):
            self.assertEqual(cipher.decrypt(cipher.encrypt(plaintext)), plaintext)

    def test_bytes_output_exact_bypass_preserves_error_contracts(self):
        class BytesSub(bytes):
            pass

        cipher = fte.FTE(output_format=fte.BytesFormat(), key=KEY)
        for plaintext in (b"", b"\x00\x00hello", os.urandom(64)):
            covertext = cipher.encrypt(plaintext)
            self.assertIs(type(covertext), bytes)
            self.assertEqual(cipher.decrypt(covertext), plaintext)
            self.assertEqual(cipher.decrypt(bytearray(covertext)), plaintext)
            self.assertEqual(cipher.decrypt(BytesSub(covertext)), plaintext)

        for bad in ("not bytes", 123, None, memoryview(b"\x01" * 40)):
            with self.subTest(bad=bad):
                with self.assertRaises(fte.InvalidCovertextError) as caught:
                    cipher.decrypt(bad)
                self.assertEqual(str(caught.exception), "invalid covertext")
                self.assertIsInstance(caught.exception.__cause__, TypeError)

        valid = cipher.encrypt(b"payload")
        tampered = valid[:-1] + bytes([valid[-1] ^ 1])
        oversized = b"\x01" + b"\x00" * cipher._max_frame_bytes
        for bad_frame in (b"", b"\x01", b"\x02" + valid[1:], tampered, oversized):
            with self.subTest(bad_frame_len=len(bad_frame)):
                with self.assertRaises(fte.InvalidCovertextError):
                    cipher.decrypt(bad_frame)

    def test_bytes_format_subclass_is_not_bypassed(self):
        calls = []

        class CountingBytesFormat(fte.BytesFormat):
            def rank(self, value: bytes) -> int:
                calls.append("rank")
                return super().rank(value) + 1

            def unrank(self, index: int) -> bytes:
                calls.append("unrank")
                return super().unrank(index - 1)

        cipher = fte.FTE(output_format=CountingBytesFormat(), key=KEY)
        covertext = cipher.encrypt(b"hello")
        self.assertEqual(cipher.decrypt(covertext), b"hello")
        self.assertEqual(calls, ["unrank", "rank"])

        # Subclass overrides that shift the rank produce distinct covertexts.
        class ShiftedBytesFormat(fte.BytesFormat):
            def rank(self, value: bytes) -> int:
                return super().rank(value) - 1

            def unrank(self, index: int) -> bytes:
                return super().unrank(index + 1)

        plain = fte.FTE(output_format=fte.BytesFormat(), key=KEY)
        shifted = fte.FTE(output_format=ShiftedBytesFormat(), key=KEY)
        shifted_ct = shifted.encrypt(b"hello")
        self.assertEqual(shifted.decrypt(shifted_ct), b"hello")
        with self.assertRaises(fte.InvalidCovertextError):
            plain.decrypt(shifted_ct)

    def test_max_plaintext_bytes_zero_allows_only_empty(self):
        cipher = fte.FTE(output_format=HexFormat(), key=KEY, max_plaintext_bytes=0)

        self.assertEqual(cipher.max_plaintext_bytes, 0)
        self.assertEqual(cipher.decrypt(cipher.encrypt(b"")), b"")
        with self.assertRaises(fte.MessageTooLargeError):
            cipher.encrypt(b"x")

    def test_public_exports(self):
        self.assertIn("FTE", fte.__all__)
        self.assertIn("RankedFormat", fte.__all__)
        self.assertIn("FormatCapacityError", fte.__all__)
        self.assertIn("FormatContractError", fte.__all__)
        self.assertIn("InvalidCovertextError", fte.__all__)
        self.assertIn("MessageTooLargeError", fte.__all__)
        self.assertIn("RegexFormat", fte.__all__)
        self.assertIs(fte.FTE, fte.core.FTE)
        self.assertIs(fte.RankedFormat, fte.formats.RankedFormat)
        # The removed Encoder wrapper, convenience functions, and
        # FiniteRankedFormat protocol stay gone.
        self.assertFalse(hasattr(fte, "Encoder"))
        self.assertFalse(hasattr(fte, "FiniteRankedFormat"))
        self.assertNotIn("encrypt", fte.__all__)
        self.assertNotIn("decrypt", fte.__all__)
        # The Encrypter is internal now: not exported, not an attribute.
        self.assertNotIn("Encrypter", fte.__all__)
        self.assertFalse(hasattr(fte, "Encrypter"))


if __name__ == "__main__":
    unittest.main()
