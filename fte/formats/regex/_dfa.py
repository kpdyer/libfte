"""Internal DFA ranking/unranking for FTE.

FTE ranks and unranks words in a deterministic finite automaton (DFA) using
pure Python and its built-in arbitrary precision integers.

The algorithm is based on:
- "Compression and ranking" by Goldberg & Sipser
- "Protocol Misidentification Made Easy with Format-Transforming Encryption"
"""

from bisect import bisect_right
from itertools import groupby
from typing import NamedTuple

__all__ = [
    "DFA",
    "InvalidFSTFormat",
    "InvalidRankInput",
    "InvalidUnrankInput",
]

# A non-dense state takes the run-grouped rank/unrank path only when its
# transitions collapse into at most ``1 / _RUN_PATH_DIVISOR`` as many runs as
# there are alphabet symbols. Each run costs roughly twice what one symbol
# costs in the per-symbol walk (tuple unpack, bound check, multiply), so the
# grouping only pays off when it removes most of the iterations; at ratios
# near one (2-symbol alphabets, states whose neighbours all differ) the plain
# per-symbol walk stays ahead. Measured break-even: rank at a runs/symbols
# ratio of about 0.4, unrank at about 0.9; one third keeps both ahead.
_RUN_PATH_DIVISOR = 3

# The digits ``int()`` accepts for bases up to 36, in order of value.
_INT_DIGITS = b"0123456789abcdefghijklmnopqrstuvwxyz"

# ``int()`` refuses to parse more than ``sys.get_int_max_str_digits()`` digits
# in a base that is not a power of two (4300 by default). 640 is the smallest
# limit a program can set, so parsing at most this many digits at a time is
# always allowed.
_INT_PARSE_CHUNK = 640

# Base-aware thresholds and leaf sizes for divide-and-conquer free-state
# ranking and unranking.
_RANK_DC_THRESHOLD_INT = 2048
_RANK_DC_THRESHOLD_RAW = 512
_RANK_RAW_LEAF = 48
_UNRANK_DC_LEAF = 96

# The bases ``format()`` writes in linear time, and its spelling for each.
_FORMAT_CODES = {2: "b", 8: "o", 16: "x"}

# Converting a free tail has a fixed cost (a method call, a table translation,
# a conversion call) that beats the per-symbol walk only once about eight
# symbols remain, i.e. from table column 7 on. Measured break-even: rank at
# three to seven remaining symbols, unrank at two to ten, depending on the
# base.
_FREE_TAIL_MIN_COL = 7


class InvalidFSTFormat(Exception):
    """Raised when the AT&T FST input is malformed."""


class InvalidRankInput(Exception):
    """Raised when a string cannot be ranked in the language."""


class InvalidUnrankInput(Exception):
    """Raised when a rank is outside the valid range."""


class _ParsedFst(NamedTuple):
    """A parsed automaton: the DFA structure without any ranking tables.

    Internal to this module: :func:`_parse_att_fst` produces one and
    :class:`DFA` consumes it.

    Attributes:
        state_count: Number of states, numbered from zero.
        final_states: The accepting states.
        transitions: (src_state, dst_state, symbol) triples.
        symbols: The alphabet, in lexicographic (ranking) order.
    """

    state_count: int
    final_states: frozenset[int]
    transitions: tuple[tuple[int, int, int], ...]
    symbols: tuple[int, ...]


def _parse_att_fst(dfa_str: str) -> _ParsedFst:
    """Parse a minimized AT&T FST formatted DFA string.

    Args:
        dfa_str: A minimized AT&T FST formatted DFA string.

    Returns:
        The parsed automaton as a :class:`_ParsedFst`.

    Raises:
        InvalidFSTFormat: If the input has a line that is neither a transition
            nor a final state, no states, no symbols, or states not numbered
            densely from zero.
    """
    states_set: set[int] = set()
    symbols_set: set[int] = set()
    final_states: set[int] = set()
    transitions: list[tuple[int, int, int]] = []

    for line in dfa_str.split('\n'):
        line = line.strip()
        if not line:
            continue

        parts = line.split('\t')

        if len(parts) == 4:
            # Transition: src_state, dst_state, input_symbol, output_symbol
            src = int(parts[0])
            dst = int(parts[1])
            symbol = int(parts[2])

            states_set.add(src)
            states_set.add(dst)
            symbols_set.add(symbol)
            transitions.append((src, dst, symbol))

        elif len(parts) == 1:
            # Final state
            final = int(parts[0])
            final_states.add(final)
            states_set.add(final)
        else:
            raise InvalidFSTFormat("Invalid FST format")

    if not states_set:
        raise InvalidFSTFormat("DFA has no states")
    if not symbols_set:
        raise InvalidFSTFormat("DFA has no symbols")

    # Raw state IDs index the transition table. With N distinct IDs,
    # endpoints 0 and N - 1 guarantee there are no gaps.
    state_count = len(states_set)
    if min(states_set) != 0 or max(states_set) != state_count - 1:
        raise InvalidFSTFormat("DFA states must be numbered 0..N-1")

    return _ParsedFst(
        state_count=state_count,
        final_states=frozenset(final_states),
        transitions=tuple(transitions),
        symbols=tuple(sorted(symbols_set)),
    )


class DFA:
    """Rank and unrank the words of a regular language by length.

    Builds the Goldberg-Sipser counting table up to a maximum ``length`` from a
    minimized AT&T FST string. :meth:`rank` and :meth:`unrank` then map
    between a word and its lexicographic index among the accepted words of
    that word's length, and :meth:`num_words` counts the accepted words of one
    length. Callers must check that the language contains words
    of the lengths they need.

    Args:
        dfa_str: A minimized AT&T FST formatted DFA string.
        length: The maximum word length the counting table supports.

    Raises:
        InvalidFSTFormat: If the string does not parse (a line that is
            neither a transition nor a final state, no states, no symbols,
            or states not numbered densely from zero) or the alphabet has a
            symbol outside the byte range 0..255.
    """

    def __init__(self, dfa_str: str, length: int):
        self._length = length
        parsed = _parse_att_fst(dfa_str)
        # The first transition identifies the start state, even if final
        # state declarations precede it in the file.
        self._start_state = parsed.transitions[0][0]
        self._symbols = parsed.symbols
        self._final_states = parsed.final_states
        self._build_delta(parsed)
        self._build_table()
        self._build_free_tail()

    def _build_delta(self, parsed: _ParsedFst) -> None:
        """Build the transition table with one extra state for missing edges."""
        dead_state = parsed.state_count
        num_symbols = len(self._symbols)

        # Index directly by byte value during construction and ranking. Reject
        # out-of-range symbols before indexing: negative values would alias.
        self._symbol_index = [-1] * 256
        for idx, symbol in enumerate(self._symbols):
            if not 0 <= symbol <= 255:
                raise InvalidFSTFormat(
                    f"symbol {symbol} is outside the byte range 0..255"
                )
            self._symbol_index[symbol] = idx

        # Initialize delta (transition table) to dead state
        self._delta = [
            [dead_state] * num_symbols for _ in range(dead_state + 1)
        ]

        # Fill in transitions
        for src, dst, symbol in parsed.transitions:
            symbol_idx = self._symbol_index[symbol]
            self._delta[src][symbol_idx] = dst

    def _build_table(self) -> None:
        """Build T[q][i] = number of accepting paths of length i from state q."""
        num_states = len(self._delta)

        # Initialize T to zeros
        self._T = [[0] * (self._length + 1) for _ in range(num_states)]

        # Base case: T[q][0] = 1 if q is a final state
        prev_col = [0] * num_states
        for q in self._final_states:
            self._T[q][0] = 1
            prev_col[q] = 1

        # Group each state's transitions into runs of consecutive symbols that
        # share a destination, collapse those into (next_state, count) pairs,
        # and split states by how many distinct destinations they have. Most
        # states send *every* symbol to a single destination (e.g. every
        # letter in ``[a-z]`` leads to the same next state), so those reduce
        # to one ``count * T[next_state]`` multiply, replacing a run of
        # identical big-integer additions. Partitioning up front keeps that
        # common single-destination path free of any per-state branching.
        # States with few runs relative to the alphabet (a literal or wildcard
        # in a 256-symbol alphabet) keep their run list so rank and unrank can
        # step over each run in one multiply; see ``_RUN_PATH_DIVISOR``.
        single = []   # (q, next_state, count)
        multi = []    # (q, [(next_state, count), ...])
        max_runs = len(self._symbols) // _RUN_PATH_DIVISOR
        self._delta_dense = [False] * num_states
        # Each run stores (destination, first symbol index, count).
        self._runs: list[list[tuple[int, int, int]] | None] = [None] * num_states
        for q in range(num_states):
            row = self._delta[q]
            counts: dict[int, int] = {}
            for next_state in row:
                counts[next_state] = counts.get(next_state, 0) + 1
            if len(counts) == 1:
                # A "dense" state sends every symbol to one destination; rank
                # and unrank use the flag to take their optimized branch.
                self._delta_dense[q] = True
                (next_state, count), = counts.items()
                single.append((q, next_state, count))
                continue
            multi.append((q, list(counts.items())))
            # A state has at least as many runs as destinations, so only
            # states that can pass the run threshold pay for the grouping.
            if len(counts) > max_runs:
                continue
            runs: list[tuple[int, int, int]] = []
            start = 0
            for next_state, group in groupby(row):
                count = len(list(group))
                runs.append((next_state, start, count))
                start += count
            if len(runs) <= max_runs:
                self._runs[q] = runs

        # Fill the table column by column: T[q][i] = sum over symbols a of
        # T[delta[q][a]][i-1].
        T = self._T
        for i in range(1, self._length + 1):
            cur_col = [0] * num_states
            for q, next_state, count in single:
                v = count * prev_col[next_state]
                cur_col[q] = v
                T[q][i] = v
            for q, items in multi:
                total = 0
                for next_state, count in items:
                    v = prev_col[next_state]
                    if v:
                        total += count * v if count > 1 else v
                cur_col[q] = total
                T[q][i] = total
            prev_col = cur_col

    def _build_free_tail(self) -> None:
        """Prepare rank and unrank for states that accept every continuation.

        A *free* state is accepting and sends every symbol back to itself;
        ``^[a-z]+$`` is in one after its first letter. The words of length
        ``m`` from a free state are all ``b ** m`` strings over the
        ``b``-symbol alphabet, so ``T[q][m] == b ** m`` and the rest of a word
        is just its rank written as an ``m``-digit base-``b`` numeral. Rank
        and unrank convert that numeral in one step, with Python's C-level
        integer conversions where the base allows, instead of one big-integer
        operation per symbol. A one-symbol alphabet has no numerals to speed
        up (every word from a free state is the lone symbol repeated, with
        rank 0) and no base for ``int()``, so it keeps the ordinary walk.
        """
        b = len(self._symbols)
        delta = self._delta
        final_states = self._final_states
        self._free = [
            b > 1 and dense and delta[q][0] == q and q in final_states
            for q, dense in enumerate(self._delta_dense)
        ]
        if not any(self._free):
            return

        symbols = bytes(self._symbols)
        self._alphabet = symbols
        # ``_powers[m] == b ** m``: the counting row of any free state.
        self._powers = self._T[self._free.index(True)]

        # Tables between symbols and digits: the digit characters of int()
        # and format() for the bases they handle, else raw digit values.
        values = bytes(range(b))
        self._digit_of = bytes.maketrans(
            symbols, _INT_DIGITS[:b] if b <= 36 else values
        )
        self._format_code = _FORMAT_CODES.get(b)
        self._symbol_of = bytes.maketrans(
            _INT_DIGITS[:b] if self._format_code else values, symbols
        )

        # The other bases convert in chunks of digits whose value fits in one
        # 30-bit CPython digit; ``_chunk_powers`` holds a chunk's place
        # values, most significant first.
        chunk = 30 // b.bit_length()
        self._chunk_powers = [b ** i for i in range(chunk - 1, -1, -1)]

    def _rank_free(self, tail: bytes) -> int:
        """Return the rank of ``tail`` read from a free state.

        That is ``tail``'s value as a base-``b`` numeral.
        """
        b = len(self._alphabet)
        if b == 256:
            return int.from_bytes(tail, "big")
        # Deleting the alphabet's bytes leaves any byte outside it.
        if tail.translate(None, self._alphabet):
            self._reject_symbol(tail)
        digits = tail.translate(self._digit_of)
        powers = self._powers
        value = 0
        if b <= 36:
            digits = digits.lstrip(b"0")
            if not digits:
                return 0
            if len(digits) > _RANK_DC_THRESHOLD_INT:
                return self._rank_free_dc(digits, b)
            for start in range(0, len(digits), _INT_PARSE_CHUNK):
                part = digits[start:start + _INT_PARSE_CHUNK]
                value = value * powers[len(part)] + int(part, b)
            return value
        # Skip leading zero digits before processing chunks in Python.
        digits = digits.lstrip(b"\0")
        if len(digits) > _RANK_DC_THRESHOLD_RAW:
            return self._rank_free_dc(digits, b)
        chunk = len(self._chunk_powers)
        for start in range(0, len(digits), chunk):
            part = digits[start:start + chunk]
            v = 0
            for digit in part:
                v = v * b + digit
            value = value * powers[len(part)] + v
        return value

    def _rank_free_dc(self, digits: bytes, b: int) -> int:
        """Divide-and-conquer base-``b`` parsing for long free-state tails.

        Balanced midpoint splits improve locality and constant factors over
        repeatedly multiplying a growing full-width integer by one chunk power.
        """
        powers = self._powers
        if b <= 36:
            def convert_int(start: int, stop: int) -> int:
                span = stop - start
                if span <= _INT_PARSE_CHUNK:
                    return int(digits[start:stop], b)
                mid = start + span // 2
                return (
                    convert_int(start, mid) * powers[stop - mid]
                    + convert_int(mid, stop)
                )

            return convert_int(0, len(digits))

        chunk = len(self._chunk_powers)

        def convert_raw(start: int, stop: int) -> int:
            span = stop - start
            if span <= _RANK_RAW_LEAF:
                value = 0
                for pos in range(start, stop, chunk):
                    part = digits[pos:min(pos + chunk, stop)]
                    v = 0
                    for digit in part:
                        v = v * b + digit
                    value = value * powers[len(part)] + v
                return value
            mid = start + span // 2
            return (
                convert_raw(start, mid) * powers[stop - mid]
                + convert_raw(mid, stop)
            )

        return convert_raw(0, len(digits))

    def _reject_symbol(self, tail: bytes) -> None:
        """Raise InvalidRankInput for the first byte of ``tail`` outside the
        alphabet."""
        for byte_val in tail:
            if self._symbol_index[byte_val] < 0:
                raise InvalidRankInput(f"Symbol {byte_val} not in alphabet")

    def _unrank_free(self, c: int, m: int) -> bytes:
        """Return the ``m``-symbol word at rank ``c`` read from a free state.

        That is ``c`` (below ``b ** m``) as an ``m``-digit base-``b`` numeral.
        """
        b = len(self._alphabet)
        if b == 256:
            return c.to_bytes(m, "big")
        if self._format_code is not None:
            numeral = format(c, f"0{m}{self._format_code}")
            return numeral.encode("ascii").translate(self._symbol_of)
        # Convert only significant digits, then pad before translating.
        # Search from b**1 so even rank zero gets one digit.
        powers = self._powers
        width = m
        if c < powers[m - 1]:
            m = bisect_right(powers, c, 1, m)
        if m > 512:
            return self._unrank_free_dc(c, m, width, b)

        # Peel one chunk at a time off the top of c, then split into digits.
        chunk_powers = self._chunk_powers
        chunk = len(chunk_powers)
        pos = m - (m % chunk or chunk)
        v, c = divmod(c, powers[pos])
        digits = [v // p % b for p in chunk_powers[chunk - (m - pos):]]
        chunks = []
        while pos:
            pos -= chunk
            v, c = divmod(c, powers[pos])
            chunks.append(v)
        digits += [v // p % b for v in chunks for p in chunk_powers]
        return bytes(digits).rjust(width, b"\0").translate(self._symbol_of)

    def _unrank_free_dc(self, c: int, m: int, width: int, b: int) -> bytes:
        """Divide-and-conquer base-``b`` conversion for long free-state tails.

        Linear chunk peeling divides a shrinking full-width integer by a small
        power at every step. Splitting at balanced chunk-aligned midpoints
        reduces constant factors and improves locality on long covertexts
        (CPython does not use FFT integer division, so asymptotic bit
        complexity remains superlinear), and leaf blocks peel single-digit
        ``b ** chunk`` values via CPython's single-digit division path. Kept in
        a separate helper so short tails (``m <= 512``) pay no closure setup
        overhead.
        """
        powers = self._powers
        chunk_powers = self._chunk_powers
        chunk = len(chunk_powers)
        base_chunk = b ** chunk

        def peel(val: int, count: int) -> list[int]:
            if count <= _UNRANK_DC_LEAF:
                local: list[int] = []
                for _ in range((count + chunk - 1) // chunk):
                    val, v = divmod(val, base_chunk)
                    local.append(v)
                local.reverse()
                return local
            half = (count // 2) // chunk * chunk
            hi, lo = divmod(val, powers[half])
            return peel(hi, count - half) + peel(lo, half)

        parts = peel(c, m)
        top_count = m % chunk or chunk
        digits = [parts[0] // p % b for p in chunk_powers[chunk - top_count:]]
        digits += [v // p % b for v in parts[1:] for p in chunk_powers]
        return bytes(digits).rjust(width, b"\0").translate(self._symbol_of)

    def rank(self, X: bytes) -> int:
        """Return the lexicographic rank of ``X`` among words of its own length.

        The rank is taken within the accepted words of length ``len(X)``; the
        caller composes a whole-language rank across lengths.

        Args:
            X: A bytes string no longer than the built ``length``.

        Returns:
            The integer rank of ``X`` among accepted words of length ``len(X)``.

        Raises:
            InvalidRankInput: If ``X`` is not bytes, is longer than ``length``,
                or is not in the language.
        """
        if not isinstance(X, (bytes, bytearray)):
            raise InvalidRankInput(
                f"Input must be bytes, not {type(X).__name__}"
            )
        if len(X) > self._length:
            raise InvalidRankInput(
                f"Input length {len(X)} exceeds built length {self._length}"
            )

        q = self._start_state
        n = len(X)

        # Hoist attribute lookups out of the per-character loop.
        T = self._T
        delta = self._delta
        dense = self._delta_dense
        free = self._free
        runs = self._runs
        symbol_index = self._symbol_index

        # Earlier positions carry larger weights. A running ``c += ...`` would
        # make every addition full width. Collect each contribution and sum
        # from the tail to keep the total small for most of the additions.
        # The non-dense loop builds each term locally before appending it.
        terms: list[int] = []
        append = terms.append

        for i in range(1, n + 1):
            byte_val = X[i - 1]

            symbol_idx = symbol_index[byte_val]
            if symbol_idx < 0:
                raise InvalidRankInput(f"Symbol {byte_val} not in alphabet")

            delta_q = delta[q]
            col = n - i

            if dense[q]:
                if free[q] and col >= _FREE_TAIL_MIN_COL:
                    # The rest of X is a base-b numeral; q stays accepting.
                    append(self._rank_free(X[i - 1:]))
                    break
                # Optimized: all transitions from q go to same state
                if symbol_idx:
                    append(T[delta_q[0]][col] * symbol_idx)
            elif (state_runs := runs[q]) is None:
                # Standard Goldberg-Sipser ranking
                s = 0
                for j in range(symbol_idx):
                    s += T[delta_q[j]][col]
                if s:
                    append(s)
            else:
                # Run-grouped ranking: every symbol in a run leads to the same
                # state, so a whole run below ``symbol_idx`` contributes
                # ``count * T[next_state][col]`` in one multiply, and the run
                # containing ``symbol_idx`` contributes its prefix.
                s = 0
                for next_state, start, count in state_runs:
                    if start + count <= symbol_idx:
                        v = T[next_state][col]
                        if v:
                            s += count * v if count > 1 else v
                    else:
                        k = symbol_idx - start
                        if k:
                            s += k * T[next_state][col]
                        break
                if s:
                    append(s)

            q = delta_q[symbol_idx]

        # Verify we ended in a final state
        if q not in self._final_states:
            raise InvalidRankInput("String does not end in accepting state")

        # ``terms`` runs from largest weight (position 1) to smallest; summing
        # the reversed sequence adds smallest-first.
        return sum(reversed(terms))

    def unrank(self, c: int, length: int) -> bytes:
        """Return the word of the given ``length`` at rank ``c``.

        Inverse of :meth:`rank` for words of exactly ``length`` bytes.

        Args:
            c: The integer rank among accepted words of ``length`` bytes.
            length: The word length to produce (0 <= length <= built length).

        Returns:
            The bytes string at rank ``c`` among words of ``length`` bytes.

        Raises:
            InvalidUnrankInput: If ``c`` is out of range for that length.
        """
        if not 0 <= length <= self._length:
            raise InvalidUnrankInput(
                f"length {length} outside [0, {self._length}]"
            )

        num_words = self._T[self._start_state][length]
        if c < 0 or c >= num_words:
            raise InvalidUnrankInput(
                f"Rank {c} out of range [0, {num_words}) for length {length}"
            )

        result = bytearray()
        append = result.append
        q = self._start_state

        # Hoist attribute lookups out of the per-character loop.
        T = self._T
        delta = self._delta
        dense = self._delta_dense
        free = self._free
        runs = self._runs
        symbols = self._symbols

        # Position i of the word draws on column length - i of the table.
        for col in range(length - 1, -1, -1):
            delta_q = delta[q]

            if dense[q]:
                if free[q] and col >= _FREE_TAIL_MIN_COL:
                    # The last col + 1 symbols are c in base b; q stays
                    # accepting.
                    result += self._unrank_free(c, col + 1)
                    break
                # Optimized: all transitions from q go to same state
                state = delta_q[0]
                divisor = T[state][col]
                if divisor:
                    # divmod computes quotient and remainder in one division.
                    char_idx, c = divmod(c, divisor)
                else:
                    char_idx = 0
            elif (state_runs := runs[q]) is None:
                # Standard Goldberg-Sipser unranking
                char_idx = 0
                state = delta_q[0]
                threshold = T[state][col]
                while c >= threshold:
                    c -= threshold
                    char_idx += 1
                    state = delta_q[char_idx]
                    threshold = T[state][col]
            else:
                # Run-grouped unranking: skip whole runs whose block of
                # ``count`` equal thresholds lies below ``c``, then locate the
                # symbol inside the absorbing run with a single divmod.
                for state, start, count in state_runs:
                    threshold = T[state][col]
                    if not threshold:
                        continue
                    block = count * threshold if count > 1 else threshold
                    if c >= block:
                        c -= block
                        continue
                    if count > 1:
                        k, c = divmod(c, threshold)
                        char_idx = start + k
                    else:
                        char_idx = start
                    break
                else:
                    # Unreachable: the range check above guarantees that the
                    # blocks of some run absorb ``c``.
                    raise InvalidUnrankInput("Rank not absorbed by any run")

            append(symbols[char_idx])
            # In every branch ``state`` is delta[q][char_idx], so it is the
            # next state regardless of which walk produced it.
            q = state

        # Verify we ended in a final state
        if q not in self._final_states:
            raise InvalidUnrankInput("Unrank did not end in accepting state")

        return bytes(result)

    def num_words(self, length: int) -> int:
        """Return the number of accepted words of exactly ``length`` bytes.

        Args:
            length: The word length to count (0 <= length <= built length).

        Returns:
            The count of accepted words of that length.
        """
        assert 0 <= length <= self._length
        return self._T[self._start_state][length]
