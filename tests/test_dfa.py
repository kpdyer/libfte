"""Direct tests for the DFA ranker under RegexFormat.

RegexFormat exercises the DFA end to end, but the ranker also has its own
contract (per-length rank/unrank, counting, and input validation) worth testing
directly.
"""

import random
import sys
import unittest

import regex2dfa

from fte.formats.regex._dfa import (
    DFA,
    InvalidFSTFormat,
    InvalidRankInput,
    InvalidUnrankInput,
)


def build(pattern, length):
    return DFA(regex2dfa.regex2dfa(pattern), length)


def flat_fst(symbols):
    """A hand-built FST for every nonempty word over ``symbols``.

    State 0 reads any symbol into accepting state 1, which loops on all of
    them, so from the second symbol on the walk is in a free state.
    """
    return (
        "".join(f"0\t1\t{s}\t{s}\n" for s in symbols)
        + "".join(f"1\t1\t{s}\t{s}\n" for s in symbols)
        + "1\n"
    )


def numeral_word(index, length, symbols):
    """Reference unrank for a flat language: ``index`` in base b."""
    out = bytearray(length)
    for i in range(length - 1, -1, -1):
        index, digit = divmod(index, len(symbols))
        out[i] = symbols[digit]
    return bytes(out)


def alphabet(size, seed):
    """A sorted ``size``-symbol byte alphabet scattered over 0..255."""
    return sorted(random.Random(seed).sample(range(256), size))


class Tests(unittest.TestCase):
    def test_counts_and_per_length_roundtrip(self):
        dfa = build(r"^[01]+$", 8)
        for length in range(1, 9):
            count = dfa.num_words(length)
            self.assertEqual(count, 2 ** length)
            for index in (0, count // 2, count - 1):
                word = dfa.unrank(index, length)
                self.assertEqual(len(word), length)
                self.assertEqual(dfa.rank(word), index)

    def test_num_words_counts_one_length(self):
        # ^[01]+$ has no empty word, so length zero counts zero.
        dfa = build(r"^[01]+$", 6)
        self.assertEqual(dfa.num_words(0), 0)
        for length in range(1, 7):
            self.assertEqual(dfa.num_words(length), 2 ** length)

    def test_unrank_rejects_out_of_range_rank(self):
        dfa = build(r"^[01]+$", 4)
        count = dfa.num_words(4)
        with self.assertRaises(InvalidUnrankInput):
            dfa.unrank(-1, 4)
        with self.assertRaises(InvalidUnrankInput):
            dfa.unrank(count, 4)

    def test_unrank_rejects_out_of_range_length(self):
        dfa = build(r"^[01]+$", 4)
        with self.assertRaises(InvalidUnrankInput):
            dfa.unrank(0, 5)   # beyond the built length
        with self.assertRaises(InvalidUnrankInput):
            dfa.unrank(0, -1)

    def test_rank_rejects_length_beyond_table(self):
        dfa = build(r"^[01]+$", 4)
        with self.assertRaises(InvalidRankInput):
            dfa.rank(b"01010")  # length 5 > built length 4

    def test_rank_rejects_symbol_outside_alphabet(self):
        dfa = build(r"^[01]+$", 4)
        with self.assertRaises(InvalidRankInput):
            dfa.rank(b"01\xff1")  # 0xff is not in the {0, 1} alphabet

    def test_rank_rejects_non_bytes(self):
        dfa = build(r"^[01]+$", 4)
        for bad in ("0101", [0x30, 0x31], 0x30, None):
            with self.subTest(bad=bad):
                with self.assertRaises(InvalidRankInput):
                    dfa.rank(bad)
        # A bytearray is bytes-like and ranks the same as its bytes.
        self.assertEqual(dfa.rank(bytearray(b"0101")), dfa.rank(b"0101"))

    def test_symbol_outside_byte_range_is_rejected(self):
        # The alphabet indexes a fixed 256-entry table: a symbol above 255
        # cannot be stored and a negative one would alias another entry. The
        # AT&T text itself parses (any integer is a symbol there); the DFA
        # rejects it when it builds the table.
        for symbol in (256, 300, -1):
            with self.subTest(symbol=symbol):
                with self.assertRaisesRegex(InvalidFSTFormat, "0..255"):
                    DFA(f"0\t1\t{symbol}\t{symbol}\n1\n", 2)
        # The byte-range edges are fine.
        dfa = DFA("0\t1\t0\t0\n0\t1\t255\t255\n1\n", 1)
        self.assertEqual(dfa.unrank(0, 1), b"\x00")
        self.assertEqual(dfa.unrank(1, 1), b"\xff")

    def test_rank_rejects_non_accepting_word(self):
        # ``^(0|1)[a-z]+$``: a leading digit must be followed by letters. A
        # second digit walks to a non-accepting (dead) state.
        dfa = build(r"^(0|1)[a-z]+$", 4)
        with self.assertRaises(InvalidRankInput):
            dfa.rank(b"0000")

    def test_malformed_fst_is_rejected(self):
        with self.assertRaises(InvalidFSTFormat):
            DFA("", 4)                 # no states
        with self.assertRaises(InvalidFSTFormat):
            DFA("0", 4)                # a final state but no transitions/symbols
        with self.assertRaises(InvalidFSTFormat):
            DFA("0\t1\t2", 4)          # a 3-field line is neither transition nor final
        with self.assertRaises(InvalidFSTFormat):
            DFA("0\t1", 4)             # nor is a 2-field line
        with self.assertRaises(InvalidFSTFormat):
            DFA("0\t2\t97\t97\n2", 4)  # states {0, 2} skip 1: not dense 0..N-1

    def test_first_transition_sets_start_state_after_final_declaration(self):
        dfa = DFA("0\n1\t0\t97\t97\n2\n", 1)
        self.assertEqual(dfa.num_words(0), 0)
        self.assertEqual(dfa.unrank(0, 1), b"a")

    def test_alphabet_is_sorted_and_deduplicated(self):
        # ``[ab]+`` written with each 'b' transition listed before its 'a'
        # transition and one 'a' transition repeated. The alphabet is the
        # sorted set of symbols seen, so 'a' still ranks below 'b' and the
        # duplicate line adds no symbol.
        dfa = DFA(
            "0\t1\t98\t98\n"
            "0\t1\t97\t97\n"
            "0\t1\t97\t97\n"
            "1\t1\t98\t98\n"
            "1\t1\t97\t97\n"
            "1\n",
            2,
        )
        self.assertEqual(dfa.num_words(0), 0)   # start state 0 is not accepting
        self.assertEqual(dfa.num_words(1), 2)
        self.assertEqual(dfa.num_words(2), 4)
        self.assertEqual(
            [dfa.unrank(i, 2) for i in range(4)], [b"aa", b"ab", b"ba", b"bb"]
        )
        self.assertEqual(dfa.rank(b"ba"), 2)

    def test_dfa_from_hand_built_fst(self):
        # Hand-built ``[01]+``: state 0 reads either bit to reach accepting
        # state 1, which loops on both. No regex2dfa involved.
        dfa = DFA(
            "0\t1\t48\t48\n"
            "0\t1\t49\t49\n"
            "1\t1\t48\t48\n"
            "1\t1\t49\t49\n"
            "1\n",
            6,
        )
        self.assertEqual(dfa.num_words(0), 0)
        for length in range(1, 7):
            count = dfa.num_words(length)
            self.assertEqual(count, 2 ** length)
            for index in (0, count // 2, count - 1):
                word = dfa.unrank(index, length)
                self.assertEqual(len(word), length)
                self.assertEqual(dfa.rank(word), index)
        self.assertEqual(dfa.unrank(0, 3), b"000")
        self.assertEqual(dfa.rank(b"111"), 7)

    def test_run_grouped_states_match_per_symbol_reference(self):
        # ``^.*abc$`` over the 256-byte alphabet: every state sends most bytes
        # to a fallback state and one or two literal bytes elsewhere, so its
        # transitions group into a handful of runs (one state has five: a
        # long run, three single bytes, another long run) and rank/unrank
        # take the run-grouped walk. The expected ranks were computed with
        # the per-symbol reference implementation.
        dfa = build(r"^.*abc$", 16)
        self.assertTrue(any(runs is not None for runs in dfa._runs))
        self.assertEqual(
            dfa.num_words(16), 20282409603651670423947251286016
        )
        expected = {
            b"\x00" * 13 + b"abc": 0,
            b"aaaaaaaaaaaaaabc": 7715269535506713847540719116641,
            b"abcabcabcabcxabc": 7715581438386765282237680345976,
            b"hello, worldaabc": 8271117963530313756381553648737,
            b"~~~~~~~~~~~~~abc": 10021896510039648915362171223678,
        }
        for word, index in expected.items():
            self.assertEqual(dfa.rank(word), index)
            self.assertEqual(dfa.unrank(index, 16), word)
        rng = random.Random(16)
        count = dfa.num_words(16)
        for index in [0, 1, count - 2, count - 1] + [
            rng.randrange(count) for _ in range(100)
        ]:
            self.assertEqual(dfa.rank(dfa.unrank(index, 16)), index)
        with self.assertRaises(InvalidRankInput):
            dfa.rank(b"a" * 16)         # walks run states, never accepts
        with self.assertRaises(InvalidUnrankInput):
            dfa.unrank(count, 16)

    def test_mixed_run_and_per_symbol_states_roundtrip(self):
        # ``^([ac]x|[bd]y)+$`` over the alphabet {a, b, c, d, x, y}: the start
        # state alternates destinations (five runs, walked per symbol) while
        # the state after b/d has only two runs (walked by run), so one word
        # crosses both code paths. Expected ranks come from the per-symbol
        # reference implementation.
        dfa = build(r"^([ac]x|[bd]y)+$", 8)
        self.assertTrue(any(runs is not None for runs in dfa._runs))
        self.assertEqual(dfa.num_words(8), 256)
        expected = {
            b"axaxaxax": 0,
            b"byaxcxdy": 75,
            b"cxbydyax": 156,
            b"dydydydy": 255,
        }
        for word, index in expected.items():
            self.assertEqual(dfa.rank(word), index)
            self.assertEqual(dfa.unrank(index, 8), word)
        for index in range(256):
            word = dfa.unrank(index, 8)
            self.assertEqual(len(word), 8)
            self.assertEqual(dfa.rank(word), index)
        with self.assertRaises(InvalidRankInput):
            dfa.rank(b"axaxaxaa")       # ends in a non-accepting state
        with self.assertRaises(InvalidRankInput):
            dfa.rank(b"axaxaxaz")       # 'z' is outside the alphabet
        with self.assertRaises(InvalidUnrankInput):
            dfa.unrank(256, 8)


class FreeTailTests(unittest.TestCase):
    """Edge cases for the free-state fast path."""

    def test_leading_zero_digits_at_power_boundaries(self):
        length = 64
        for b in (26, 62):
            # The zero digit is a nonzero byte in both alphabets.
            symbols = list(range(1, b + 1))
            dfa = DFA(flat_fst(symbols), length)
            for exponent in (0, 5, 6, length - 2, length - 1):
                for index in (b ** exponent - 1, b ** exponent):
                    with self.subTest(base=b, exponent=exponent, index=index):
                        word = numeral_word(index, length, symbols)
                        self.assertEqual(dfa.unrank(index, length), word)
                        self.assertEqual(dfa.rank(word), index)

    def test_rank_rejects_symbols_outside_the_alphabet(self):
        # A byte outside the alphabet anywhere in a free tail is reported
        # like the per-symbol walk reports it: the first offending byte.
        for b in (16, 26, 62, 254):
            symbols = alphabet(b, seed=b)
            dfa = DFA(flat_fst(symbols), 700)
            outsiders = [v for v in range(256) if v not in symbols]
            for length in (20, 700):
                word = numeral_word(12345, length, symbols)
                for bad in (outsiders[0], outsiders[-1]):
                    with self.subTest(base=b, length=length, bad=bad):
                        corrupt = bytearray(word)
                        corrupt[length - 3] = bad
                        corrupt[length - 1] = outsiders[0]
                        with self.assertRaisesRegex(
                            InvalidRankInput, f"Symbol {bad} not in alphabet"
                        ):
                            dfa.rank(bytes(corrupt))

    def test_rank_accepts_bytearray(self):
        for b in (2, 26, 62, 256):
            symbols = alphabet(b, seed=b)
            dfa = DFA(flat_fst(symbols), 700)
            word = numeral_word(3 ** 400, 700, symbols)
            with self.subTest(base=b):
                self.assertEqual(dfa.rank(bytearray(word)), 3 ** 400)

    def test_long_tails_divide_and_conquer_boundaries(self):
        # Exercises _unrank_free_dc (m > 512) across non-power-of-two bases,
        # leading-zero padding, zero sub-blocks, and chunk boundaries.
        for b in (10, 26, 36, 62, 254):
            symbols = alphabet(b, seed=b)
            for length in (513, 1024, 2048):
                dfa = DFA(flat_fst(symbols), length)
                rng = random.Random(b * 10000 + length)
                indices = [
                    0,
                    1,
                    b ** 512 - 1,
                    b ** 512,
                    b ** (length - 1) - 1,
                    b ** (length - 1),
                    b ** length - 1,
                    rng.randrange(b ** length),
                ]
                for index in indices:
                    with self.subTest(base=b, length=length, index=index):
                        word = numeral_word(index, length, symbols)
                        self.assertEqual(dfa.unrank(index, length), word)
                        self.assertEqual(dfa.rank(word), index)

    def test_long_tails_rank_dc_parity_and_errors(self):
        # Exercises _rank_free_dc across both int() (>2048 for b<=36) and raw
        # chunk (>512 for b>36) thresholds, including bytearray, leading zeros,
        # and first-offending-symbol InvalidRankInput parity.
        cases = (
            (10, 2100),
            (26, 2100),
            (36, 2100),
            (37, 600),
            (62, 600),
            (254, 600),
        )
        for b, length in cases:
            symbols = alphabet(b, seed=b + 100)
            dfa = DFA(flat_fst(symbols), length)
            outsiders = [v for v in range(256) if v not in symbols]
            rng = random.Random(b * 100000 + length)
            indices = (
                0,
                1,
                b ** (length - 1),
                b ** length - 1,
                rng.randrange(b ** length),
            )
            for index in indices:
                word = numeral_word(index, length, symbols)
                with self.subTest(base=b, length=length, index=index):
                    self.assertEqual(dfa.rank(word), index)
                    self.assertEqual(dfa.rank(bytearray(word)), index)
                    self.assertEqual(dfa.unrank(index, length), word)

            bad_first, bad_second = outsiders[0], outsiders[-1]
            corrupt = bytearray(numeral_word(indices[-1], length, symbols))
            corrupt[10] = bad_first
            corrupt[length - 1] = bad_second
            with self.subTest(base=b, invalid_first=bad_first):
                with self.assertRaisesRegex(
                    InvalidRankInput, f"^Symbol {bad_first} not in alphabet$"
                ):
                    dfa.rank(bytes(corrupt))
                with self.assertRaisesRegex(
                    InvalidRankInput, f"^Symbol {bad_first} not in alphabet$"
                ):
                    dfa.rank(corrupt)

    @unittest.skipUnless(
        hasattr(sys, "set_int_max_str_digits"), "no int/str digit limit"
    )
    def test_long_tails_work_under_the_lowest_int_digit_limit(self):
        # int() limits the digits it parses in non-power-of-two bases; 640 is
        # the lowest limit Python allows. Ranking must not trip over it,
        # including above the 2048-symbol D&C threshold.
        previous = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(640)
        try:
            for b in (10, 26, 36):
                symbols = alphabet(b, seed=b)
                dfa = DFA(flat_fst(symbols), 2500)
                index = random.Random(b).randrange(b ** 2500)
                word = numeral_word(index, 2500, symbols)
                with self.subTest(base=b):
                    self.assertEqual(dfa.rank(word), index)
                    self.assertEqual(dfa.unrank(index, 2500), word)
        finally:
            sys.set_int_max_str_digits(previous)


if __name__ == "__main__":
    unittest.main()
