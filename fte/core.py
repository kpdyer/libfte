"""The FTE engine: ``rank_in -> transform -> unrank_out``.

The engine owns encryption and framing; :mod:`fte.formats` providers own the
reversible ordering of plaintext and covertext values.
"""

from __future__ import annotations

import hashlib
import warnings
from collections.abc import Callable, Sized
from typing import Generic, Protocol, TypeVar, cast

from fte import _frame as frame
from fte._encrypter import DecryptionError, Encrypter
from fte.formats.base import RankedFormat
from fte.formats.bytes import BytesFormat


__all__ = [
    "FTE",
    "FTEError",
    "FormatCapacityError",
    "FormatContractError",
    "InvalidCovertextError",
    "InvalidPlaintextError",
    "MessageTooLargeError",
    "SmallDomainError",
]


Covertext = TypeVar("Covertext")
Plaintext = TypeVar("Plaintext")


class FTEError(Exception):
    """Base class for errors raised by the FTE engine."""


class FormatContractError(FTEError):
    """Raised when a format violates the :class:`RankedFormat` contract."""


class FormatCapacityError(FTEError):
    """Raised when a format cannot represent an encrypted payload rank."""


class MessageTooLargeError(FTEError):
    """Raised when plaintext exceeds the configured resource limit."""


class InvalidCovertextError(FTEError):
    """Raised when a covertext cannot be decrypted back to a plaintext."""


class InvalidPlaintextError(FTEError):
    """Raised when a plaintext is not a member of the input format."""


class SmallDomainError(FTEError):
    """Raised when a deterministic domain is below the format-preserving floor."""


# Apply the FF1 minimum domain size (Draft SP 800-38G Rev 1) to every
# deterministic cipher. Callers cannot lower this limit.
_FF1_DOMAIN_FLOOR = 1_000_000

# Namespace prefix for the deterministic effective tweak. Bumping it changes the
# tweak of every deterministic covertext, so it is part of the wire contract.
_DETERMINISTIC_TWEAK_PREFIX = b"fte:v2:ff1:1|"


class _IntegerCipher(Protocol):
    def encrypt_int(self, x: int, /, *, domain: int, tweak: bytes) -> int: ...
    def decrypt_int(self, y: int, /, *, domain: int, tweak: bytes) -> int: ...


def _load_ff1():
    """Defer importing ``ffx.FF1`` until the engine needs it."""

    from ffx import FF1  # type: ignore[import-untyped]

    return FF1


class FTE(Generic[Plaintext, Covertext]):
    """Encrypt a value of the input format into one of the output format.

    Construct with keyword-only arguments::

        FTE(input_format=..., output_format=..., key=..., cipher=...)

    The default ``input_format`` is :class:`~fte.formats.bytes.BytesFormat`.
    With ``FTE(output_format=fmt, key=key)``, the engine encrypts bytes using
    authenticated encryption and returns a value in ``fmt``.

    Set ``cipher`` to ``"aes-ctr-hmac"``, ``"ff1"``, a cipher object, or
    ``None``. With ``None``, bytes input selects ``"aes-ctr-hmac"``. For other inputs,
    matching format fingerprints select ``"ff1"`` and trigger a
    :class:`DeprecationWarning`. All other format pairs require an explicit
    cipher. Pass ``cipher="ff1"`` explicitly for unauthenticated encryption.

    Use a 32-byte ``key`` for ``"aes-ctr-hmac"`` (16 bytes for encryption and
    16 for the MAC) and 16, 24, or 32 bytes for ``"ff1"``. Never reuse a key
    across the two ciphers. The constructions are unrelated and share no
    security proof.

    Authenticated encryption randomizes each covertext, so encrypting the
    same plaintext twice produces different covertexts. For non-bytes input,
    the engine first serializes the rank at a fixed width determined by the
    input format's cardinality. The frame length then stays the same for
    every plaintext.

    For bytes input, ``max_plaintext_bytes`` limits plaintext size and bounds
    the frame length accepted during decryption. Non-bytes inputs reject this
    argument because their cardinality already fixes the rank width.

    For format-preserving encryption, pass the same ``input_format`` and
    ``output_format`` with ``cipher="ff1"``. The cipher preserves length if the
    format provides ``slice_bounds`` and integer ``min_length`` and
    ``max_length`` attributes. Otherwise it permutes the whole language. See
    :attr:`preserve_length`.

    FF1 and cipher objects are deterministic and unauthenticated. Equal
    plaintexts produce equal covertexts under the same key and tweak. Pass
    distinct ``tweak`` values for different records. Supply the same keyword
    argument to :meth:`encrypt` and :meth:`decrypt` for each record.
    Authenticated encryption has no associated-data support and rejects
    nonempty tweaks.

    The size of the input space limits the strength of deterministic
    encryption. Small domains are vulnerable to brute force regardless of
    key size. An input domain below one million values always raises
    :class:`SmallDomainError` (Draft SP 800-38G Rev 1).

    Passing an object with ``encrypt_int(x, *, domain, tweak) -> int`` and
    ``decrypt_int(y, *, domain, tweak) -> int`` is deprecated and emits
    :class:`DeprecationWarning`. Existing objects keep their behavior and
    use their own keys. The engine ignores the ``FTE`` key argument for these
    objects. Keep the original object to decrypt old data, since a named
    cipher may be incompatible with existing ciphertexts.
    """

    _FRAME_VERSION = frame.FRAME_VERSION
    _CIPHERTEXT_EXPANSION = Encrypter._CTXT_EXPANSION

    _DEFAULT_MAX_PLAINTEXT_BYTES = 1 << 20
    _ENCRYPTER_MAX_PLAINTEXT_BYTES = Encrypter._MAX_PLAINTEXT_LENGTH

    __slots__ = (
        "_input_format",
        "_output_format",
        "_input_is_bytes",
        "_output_is_exact_bytes",
        "_cipher_mode",  # "aes-ctr-hmac" | "deterministic"
        "_cipher",       # deterministic mode only
        "_encrypter",    # authenticated mode only
        "_slice_bounds",
        "_tweak_base",   # deterministic mode only
        "_n_in",         # finite input cardinality, else None
        "_n_out",        # finite output cardinality, else None
        # Plaintext and frame size limits
        "_resource_max",
        "_max_plaintext_bytes",
        "_max_frame_bytes",
    )

    def __init__(
        self,
        *,
        input_format: RankedFormat[Plaintext] | None = None,
        output_format: RankedFormat[Covertext] | None = None,
        key: bytes,
        cipher: str | object | None = None,
        max_plaintext_bytes: int | None = None,
    ) -> None:
        # ---- resolve the format pair -----------------------------------
        if output_format is None:
            raise ValueError("output_format is required")
        if input_format is None:
            input_format = cast(RankedFormat[Plaintext], BytesFormat())

        self._validate_format(input_format, "input_format")
        self._validate_format(output_format, "output_format")

        input_is_bytes = isinstance(input_format, BytesFormat)

        n_in = self._finite_cardinality(input_format, "input_format")
        n_out = self._finite_cardinality(output_format, "output_format")

        fp_in = getattr(input_format, "fingerprint", None)
        fp_out = getattr(output_format, "fingerprint", None)

        # ---- resolve the cipher ----------------------------------------
        inferred_ff1 = False
        if cipher is None:
            if input_is_bytes:
                cipher = "aes-ctr-hmac"
            elif (
                isinstance(fp_in, bytes)
                and isinstance(fp_out, bytes)
                and fp_in == fp_out
            ):
                cipher = "ff1"
                inferred_ff1 = True
            else:
                raise ValueError(
                    "cannot infer cipher for this format pair; pass "
                    "cipher='ff1' for a deterministic transform, "
                    "cipher='aes-ctr-hmac' "
                    "for authenticated encryption"
                )

        if isinstance(cipher, str):
            if cipher == "aes-ctr-hmac":
                cipher_mode = "aes-ctr-hmac"
            elif cipher == "ff1":
                cipher_mode = "deterministic"
            else:
                raise ValueError(
                    f"unknown cipher {cipher!r}; expected 'aes-ctr-hmac' "
                    "or 'ff1'"
                )
        else:
            if not callable(getattr(cipher, "encrypt_int", None)) or not callable(
                getattr(cipher, "decrypt_int", None)
            ):
                raise TypeError(
                    "cipher object must provide callable encrypt_int() and "
                    "decrypt_int() methods"
                )
            cipher_mode = "deterministic"

        if not isinstance(key, bytes):
            raise TypeError("key must be bytes")

        # max_plaintext_bytes is a bytes-input resource knob; it has no meaning
        # for a non-bytes input, whose size the format cardinality already
        # fixes.
        if not input_is_bytes and max_plaintext_bytes is not None:
            raise ValueError(
                "max_plaintext_bytes is only valid with a bytes input_format"
            )
        if max_plaintext_bytes is not None and (
            type(max_plaintext_bytes) is not int
            or not 0 <= max_plaintext_bytes <= self._ENCRYPTER_MAX_PLAINTEXT_BYTES
        ):
            raise ValueError(
                "max_plaintext_bytes must be an integer between 0 and 2**32 - 1"
            )

        self._input_format = input_format
        self._output_format = output_format
        self._input_is_bytes = input_is_bytes
        # Exact type check so BytesFormat subclasses overriding rank/unrank
        # still execute their own methods.
        self._output_is_exact_bytes = type(output_format) is BytesFormat
        self._cipher_mode = cipher_mode
        self._slice_bounds: Callable[[int], tuple[int, int]] | None = None
        self._n_in = n_in
        self._n_out = n_out
        self._max_plaintext_bytes: int | None = None

        if cipher_mode == "deterministic":
            self._init_deterministic(cipher, key, fp_in, fp_out)
            if inferred_ff1:
                warnings.warn(
                    "Implicit FF1 selection is deprecated and will be removed "
                    "in a future breaking release; pass cipher='ff1' explicitly "
                    "to select deterministic, unauthenticated encryption. "
                    "Explicit selection preserves existing ciphertexts.",
                    DeprecationWarning,
                    stacklevel=2,
                )
        else:
            if len(key) != 32:
                raise ValueError(
                    "Key must be exactly 32 bytes "
                    "(16 for encryption + 16 for MAC)"
                )
            self._encrypter = Encrypter(key[:16], key[16:])
            self._init_ae_capacity(max_plaintext_bytes)

        if not isinstance(cipher, str):
            warnings.warn(
                "Passing a cipher object to FTE is deprecated; use "
                "cipher='ff1' or cipher='aes-ctr-hmac' for new data. "
                "Keep the original cipher to decrypt existing "
                "custom-cipher covertexts until migrated.",
                DeprecationWarning,
                stacklevel=2,
            )

    # ------------------------------------------------------------------ #
    # Construction helpers                                               #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _validate_format(fmt: object, name: str) -> None:
        if isinstance(fmt, type):
            raise TypeError(f"{name} must be an instance, not a class")
        if not callable(getattr(fmt, "rank", None)) or not callable(
            getattr(fmt, "unrank", None)
        ):
            raise TypeError(
                f"{name} must provide callable rank() and unrank() methods"
            )

    @staticmethod
    def _finite_cardinality(fmt: object, name: str) -> int | None:
        cardinality = getattr(fmt, "cardinality", None)
        if cardinality is not None and (
            type(cardinality) is not int or cardinality <= 0
        ):
            raise FormatContractError(
                f"{name}.cardinality must be a positive integer when provided"
            )
        return cardinality

    def _init_deterministic(
        self,
        cipher: str | object,
        key: bytes,
        fp_in: object,
        fp_out: object,
    ) -> None:
        if self._n_in is None or self._n_out is None:
            raise FormatCapacityError(
                "the deterministic cipher requires both formats to be finite "
                "(expose a positive cardinality)"
            )
        if self._n_in > self._n_out:
            raise FormatCapacityError(
                f"input cardinality {self._n_in} exceeds output cardinality "
                f"{self._n_out}; a permutation cannot be injective"
            )
        if not isinstance(fp_in, bytes) or not isinstance(fp_out, bytes):
            raise ValueError(
                "the deterministic cipher requires both formats to expose a "
                "bytes fingerprint"
            )

        # Equal formats can preserve length if the input exposes rank slices.
        if fp_in == fp_out:
            self._slice_bounds = self._checked_slice_bounds(self._n_in)

        # The input is the smaller domain. Check its size globally or, for
        # length preservation, separately for each nonempty slice above.
        if self._slice_bounds is None and self._n_in < _FF1_DOMAIN_FLOOR:
            raise SmallDomainError(
                f"input domain {self._n_in} is below the format-preserving "
                f"floor {_FF1_DOMAIN_FLOOR}; enlarge the input format"
            )

        # Resolve the concrete cipher object.
        if isinstance(cipher, str):  # cipher == "ff1"
            FF1 = _load_ff1()
            if len(key) not in (16, 24, 32):
                raise ValueError(
                    "cipher='ff1' requires a 16, 24, or 32 byte key"
                )
            self._cipher: _IntegerCipher = FF1(key)
        else:
            self._cipher = cast(_IntegerCipher, cipher)

        # Length-prefix the fingerprints so the digest input is injective in
        # (fp_in, fp_out, mode) even for fingerprints containing separator
        # bytes or of unusual lengths.
        mode_tag = b"L" if self._slice_bounds is not None else b"G"
        self._tweak_base = hashlib.sha256(
            _DETERMINISTIC_TWEAK_PREFIX
            + len(fp_in).to_bytes(4, "big")
            + fp_in
            + len(fp_out).to_bytes(4, "big")
            + fp_out
            + mode_tag
        ).digest()

    def _checked_slice_bounds(
        self, cardinality: int
    ) -> Callable[[int], tuple[int, int]] | None:
        fmt = self._input_format
        bounds = getattr(fmt, "slice_bounds", None)
        if not callable(bounds):
            return None
        lo = getattr(fmt, "min_length", None)
        if type(lo) is not int:
            return None
        hi = getattr(fmt, "max_length", None)
        if type(hi) is not int:
            return None
        if not 0 <= lo <= hi < 2**32:
            raise FormatContractError("invalid length range for length slices")

        offending = []
        for length in range(lo, hi + 1):
            try:
                offset, count = bounds(length)
            except Exception as exc:
                raise FormatContractError(f"invalid slice at length {length}") from exc
            if (
                type(offset) is not int or type(count) is not int
                or offset < 0 or count < 0 or offset + count > cardinality
            ):
                raise FormatContractError(f"invalid slice at length {length}")
            if 0 < count < _FF1_DOMAIN_FLOOR:
                offending.append(length)
        if offending:
            raise SmallDomainError(
                f"length slices {offending} are below the format-preserving "
                f"floor {_FF1_DOMAIN_FLOOR}; widen the alphabet or raise the minimum length"
            )
        return bounds

    def _init_ae_capacity(self, max_plaintext_bytes: int | None) -> None:
        if self._input_is_bytes:
            # Classic behavior: the resource ceiling and capacity limit are
            # driven by the output format alone; the bytes input is unbounded.
            cardinality = self._n_out
            resource_max = (
                self._DEFAULT_MAX_PLAINTEXT_BYTES
                if max_plaintext_bytes is None
                else max_plaintext_bytes
            )
            if cardinality is None:
                effective = resource_max
            else:
                capacity_limit = frame.capacity_plaintext_limit(
                    cardinality, self._CIPHERTEXT_EXPANSION
                )
                if capacity_limit < 0:
                    raise FormatCapacityError(
                        "format is too small to hold even an empty encrypted "
                        "message"
                    )
                effective = min(resource_max, capacity_limit)

            self._resource_max = resource_max
            self._max_plaintext_bytes = effective
            self._max_frame_bytes = effective + 1 + self._CIPHERTEXT_EXPANSION
            return

        # AE over a finite non-bytes input: the plaintext is the fixed-width
        # big-endian serialization of an input rank in [0, n_in), padded to the
        # smallest W with 256**W >= n_in, so every frame has the same length
        # and the covertext reveals nothing about the rank. (The shortlex
        # length of n_in - 1 would be one byte short for e.g. n_in = 257.)
        # There is no separate resource knob (max_plaintext_bytes was rejected
        # earlier).
        if self._n_in is None:
            raise FormatCapacityError(
                "a non-bytes input_format must expose a finite cardinality "
                "for the 'aes-ctr-hmac' cipher"
            )
        max_pt_bytes = ((self._n_in - 1).bit_length() + 7) // 8
        self._max_plaintext_bytes = max_pt_bytes
        self._max_frame_bytes = max_pt_bytes + 1 + self._CIPHERTEXT_EXPANSION

        if self._n_out is not None:
            output_capacity = frame.capacity_plaintext_limit(
                self._n_out, self._CIPHERTEXT_EXPANSION
            )
            if output_capacity < max_pt_bytes:
                raise FormatCapacityError(
                    "output format cannot represent every authenticated frame "
                    f"for this input (needs room for {max_pt_bytes} plaintext "
                    f"bytes, holds {max(output_capacity, 0)})"
                )

    # ------------------------------------------------------------------ #
    # Public properties                                                  #
    # ------------------------------------------------------------------ #
    @property
    def input_format(self) -> RankedFormat[Plaintext]:
        """The input (plaintext) format."""

        return self._input_format

    @property
    def output_format(self) -> RankedFormat[Covertext]:
        """The output (covertext) format."""

        return self._output_format

    @property
    def cipher(self) -> str:
        """The resolved cipher mode: ``"aes-ctr-hmac"`` or ``"deterministic"``."""

        return self._cipher_mode

    @property
    def preserve_length(self) -> bool:
        """Whether the deterministic transform permutes each length in place.

        Inferred, not configured: true when the input and output are the same
        format and it can name its per-length slices, so a value keeps its
        length; false otherwise (a cross-format map, or a format without
        ``slice_bounds``). Always false for the ``aes-ctr-hmac`` cipher.
        """

        return self._slice_bounds is not None

    @property
    def max_plaintext_bytes(self) -> int | None:
        """Largest plaintext this instance accepts (AE cipher only).

        For bytes input, this is the smaller of the resource ceiling (1 MiB
        by default) and any finite output capacity. An explicit constructor
        limit can raise or lower the ceiling, up to 2**32 - 1 bytes. The same
        limit bounds accepted frame lengths during decryption. For a finite
        non-bytes input it is the fixed serialization width of every input
        rank; for the deterministic cipher it is ``None``.
        """

        return self._max_plaintext_bytes

    # ------------------------------------------------------------------ #
    # Encrypt / decrypt                                                  #
    # ------------------------------------------------------------------ #
    def encrypt(self, plaintext: Plaintext, /, *, tweak: bytes = b"") -> Covertext:
        """Encrypt ``plaintext`` into a value of the output format."""

        tweak = self._validate_tweak(tweak)
        if self._cipher_mode == "aes-ctr-hmac":
            return self._encrypt_ae(plaintext)
        return self._encrypt_deterministic(plaintext, tweak)

    def decrypt(self, covertext: Covertext, /, *, tweak: bytes = b"") -> Plaintext:
        """Decrypt one output-format value back to a plaintext."""

        tweak = self._validate_tweak(tweak)
        if self._cipher_mode == "aes-ctr-hmac":
            return self._decrypt_ae(covertext)
        return self._decrypt_deterministic(covertext, tweak)

    def _validate_tweak(self, tweak: bytes) -> bytes:
        if not isinstance(tweak, (bytes, bytearray)):
            raise TypeError("tweak must be bytes")
        tweak = bytes(tweak)
        if self._cipher_mode == "aes-ctr-hmac" and tweak:
            raise ValueError(
                "the 'aes-ctr-hmac' cipher has no associated-data support; a "
                "non-empty tweak is only valid with a deterministic cipher"
            )
        return tweak

    def _rank_plaintext(self, plaintext: Plaintext) -> int:
        try:
            r = self._input_format.rank(plaintext)
        except Exception as exc:
            raise InvalidPlaintextError("invalid plaintext") from exc
        assert self._n_in is not None
        if type(r) is not int or not 0 <= r < self._n_in:
            raise InvalidPlaintextError(
                "plaintext rank is outside the input format's rank space"
            )
        return r

    def _rank_covertext(self, covertext: Covertext) -> int:
        try:
            index = self._output_format.rank(covertext)
        except Exception as exc:
            raise InvalidCovertextError("invalid covertext") from exc
        if type(index) is not int or index < 0:
            raise FormatContractError(
                "format.rank() must return a non-negative integer"
            )
        if self._n_out is not None and index >= self._n_out:
            raise InvalidCovertextError("invalid covertext")
        return index

    # ---- deterministic path ------------------------------------------ #
    def _deterministic_domain(
        self, value: object, tweak: bytes, error: type[FTEError]
    ) -> tuple[int, int, bytes]:
        """Return the rank offset, domain size and tweak for this value."""
        if self._slice_bounds is None:
            assert self._n_out is not None
            return 0, self._n_out, self._tweak_base + tweak

        try:
            length = len(cast(Sized, value))
            offset, count = self._slice_bounds(length)
            length_tag = length.to_bytes(4, "big")
        except Exception as exc:
            raise error("invalid length for format") from exc
        if count <= 0:
            raise error("empty length slice")
        return offset, count, self._tweak_base + length_tag + tweak

    def _encrypt_deterministic(self, plaintext: Plaintext, tweak: bytes) -> Covertext:
        offset, count, call_tweak = self._deterministic_domain(
            plaintext, tweak, InvalidPlaintextError
        )
        rank = self._rank_plaintext(plaintext) - offset
        if not 0 <= rank < count:
            raise InvalidPlaintextError("plaintext is outside its length slice")
        c = self._cipher.encrypt_int(rank, domain=count, tweak=call_tweak)
        return self._output_format.unrank(offset + c)

    def _decrypt_deterministic(self, covertext: Covertext, tweak: bytes) -> Plaintext:
        offset, count, call_tweak = self._deterministic_domain(
            covertext, tweak, InvalidCovertextError
        )
        rank = self._rank_covertext(covertext) - offset
        if not 0 <= rank < count:
            raise InvalidCovertextError("invalid covertext")
        x = self._cipher.decrypt_int(rank, domain=count, tweak=call_tweak)
        # A larger output space can decode to a rank outside the input.
        assert self._n_in is not None
        index = offset + x
        if index >= self._n_in:
            raise InvalidCovertextError("invalid covertext")
        return self._input_format.unrank(index)

    # ---- AE path ------------------------------------------------------ #
    def _encrypt_ae(self, plaintext: Plaintext) -> Covertext:
        assert self._max_plaintext_bytes is not None
        pt_bytes: bytes
        if self._input_is_bytes:
            if not isinstance(plaintext, bytes):
                raise TypeError("plaintext must be bytes")
            pt_bytes = plaintext
            # Exceeding the resource ceiling is the caller's own limit;
            # exceeding a finite format's capacity is the format being too
            # small. The capacity check is the exact inverse of
            # frame.capacity_plaintext_limit.
            if len(pt_bytes) > self._resource_max:
                raise MessageTooLargeError(
                    "plaintext exceeds the configured max_plaintext_bytes"
                )
            if len(pt_bytes) > self._max_plaintext_bytes:
                raise FormatCapacityError(
                    "format cannot represent every encrypted payload at this "
                    "length"
                )
        else:
            r = self._rank_plaintext(plaintext)
            pt_bytes = r.to_bytes(self._max_plaintext_bytes, "big")

        ciphertext = self._encrypter.encrypt(pt_bytes)
        framed = self._FRAME_VERSION + ciphertext
        if self._output_is_exact_bytes:
            return cast(Covertext, framed)
        index = frame.bytes_to_rank(framed)
        try:
            return self._output_format.unrank(index)
        except Exception as exc:
            raise FormatCapacityError(
                "format cannot represent the encrypted payload rank"
            ) from exc

    def _decrypt_ae(self, covertext: Covertext) -> Plaintext:
        if self._output_is_exact_bytes:
            # Match _rank_covertext() + BytesFormat.rank() error contracts
            # without materializing a shortlex integer for raw byte frames.
            if not isinstance(covertext, (bytes, bytearray)):
                raise InvalidCovertextError("invalid covertext") from TypeError(
                    "value must be bytes"
                )
            if len(covertext) > self._max_frame_bytes:
                raise InvalidCovertextError("invalid covertext")
            framed = bytes(covertext)
        else:
            # A bytes covertext longer than the largest frame can never decrypt;
            # reject it before rank() materializes a huge integer from junk.
            if (
                isinstance(self._output_format, BytesFormat)
                and isinstance(covertext, (bytes, bytearray))
                and len(covertext) > self._max_frame_bytes
            ):
                raise InvalidCovertextError("invalid covertext")
            index = self._rank_covertext(covertext)
            # Reject oversized ranks before doing arithmetic on a huge integer.
            if index.bit_length() > 8 * self._max_frame_bytes + 1:
                raise InvalidCovertextError("invalid covertext")
            if frame.rank_byte_length(index) > self._max_frame_bytes:
                raise InvalidCovertextError("invalid covertext")

            framed = frame.rank_to_bytes(index)
        if not framed.startswith(self._FRAME_VERSION) or len(framed) < (
            len(self._FRAME_VERSION) + self._CIPHERTEXT_EXPANSION
        ):
            raise InvalidCovertextError("invalid covertext")

        ciphertext = framed[len(self._FRAME_VERSION):]
        try:
            pt_bytes = self._encrypter.decrypt(ciphertext)
        except DecryptionError:
            pt_bytes = None
        if pt_bytes is None:
            # Raise outside the handler to keep backend errors out of the chain.
            raise InvalidCovertextError("invalid covertext") from None

        if self._input_is_bytes:
            return cast(Plaintext, pt_bytes)
        assert self._n_in is not None
        if len(pt_bytes) != self._max_plaintext_bytes:
            raise InvalidCovertextError("invalid covertext")
        r = int.from_bytes(pt_bytes, "big")
        if r >= self._n_in:
            raise InvalidCovertextError("invalid covertext")
        return self._input_format.unrank(r)
