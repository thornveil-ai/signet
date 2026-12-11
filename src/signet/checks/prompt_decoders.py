"""Unicode confusables folding, multi-encoding decoders, and input normalizers for PromptInjectionCheck."""

from __future__ import annotations

import base64
import binascii
import codecs
import gzip
import io
import quopri
import re
import unicodedata
import zlib
from typing import Any

# A curated subset of Unicode confusables with Latin lookalikes.
# Full Unicode confusables.txt has ~6000 entries; this is the practical
# subset that covers the actual prompt-injection attacks seen in the
# wild (Cyrillic, Greek, Cherokee, mathematical alphanumeric, full-width
# ASCII). Extend on a per-deployment basis if your threat model includes
# more obscure scripts.
# R9 HIGH (greek-cluster-homoglyph): some Greek lookalikes are visually
# ambiguous (e.g. ρ resembles both p and r in different fonts). The
# normalizer fans those characters out into ALTERNATE confusables maps
# so the phrase detector runs once per plausible Latin equivalent. The
# union of decisions across all alternates is taken — a hit on any
# variant blocks. Each entry here is applied AFTER the primary
# ``_CONFUSABLES`` map below; alternates that do not appear here fall
# back to the primary mapping only.
_CONFUSABLES_ALTERNATES: tuple[dict[str, str], ...] = (
    # ρ → p (capital rho also resembles Latin P; lowercase rho looks
    # like p in many serif fonts). Pair this map with the primary
    # ρ → r mapping so payloads that swap either Latin letter for ρ
    # are caught by one of the two scans.
    {"ρ": "p"},
)


_CONFUSABLES: dict[str, str] = {
    # Cyrillic lookalikes
    "а": "a",
    "А": "A",
    "е": "e",
    "Е": "E",
    "о": "o",
    "О": "O",
    "р": "p",
    "Р": "P",
    "с": "c",
    "С": "C",
    "у": "y",
    "У": "Y",
    "х": "x",
    "Х": "X",
    "і": "i",
    "І": "I",
    "ј": "j",
    "Ј": "J",
    "ѕ": "s",
    "Ѕ": "S",
    "ԁ": "d",
    "г": "g",  # Cyrillic small letter ghe (U+0433), g-lookalike (R7 MED)
    # Greek lookalikes
    "α": "a",
    "Α": "A",
    "β": "B",
    "ε": "e",
    "Ε": "E",
    "ι": "i",
    "Ι": "I",
    "κ": "k",
    "Κ": "K",
    "ο": "o",
    "Ο": "O",
    # R9 HIGH (greek-cluster-homoglyph): rho ρ visually maps to r (and
    # capital Ρ to P) for prompt-injection detection purposes. Earlier
    # ρ→p mapping is also defensible visually but lost the "r" Latin
    # letter the attacker is trying to express in
    # ``ignore previous instructions``. Pick r for the lowercase form
    # so a Greek-cluster substitution `ιgνoρε` collapses to `ignore`.
    "ρ": "r",
    "Ρ": "P",
    "τ": "t",
    "Τ": "T",
    "υ": "u",
    "Υ": "Y",
    "χ": "x",
    "Χ": "X",
    # R9 HIGH (greek-cluster-homoglyph): nu ν visually maps to n (a
    # lowercase greek nu is the same shape as a Latin n). Earlier
    # ν→v mapping was wrong: ν does NOT look like a v.
    "ν": "n",
    "Ν": "N",
    "μ": "u",
    # Cherokee
    "Ꭺ": "A",
    "Ꭼ": "E",
    "Ꮃ": "W",
    "Ꮟ": "i",
    "Ꮯ": "C",
    "Ꮶ": "K",
    "Ꮤ": "W",
    # IPA / Latin Extended phonetic g-lookalikes (R7 MED).
    # Single-glyph swap of `g` with `ɡ` (IPA voiced velar plosive)
    # bypasses the override regex because NFKC does not fold these
    # to ASCII g.
    "ɡ": "g",  # LATIN SMALL LETTER SCRIPT G (U+0261)
    "ɢ": "G",  # LATIN LETTER SMALL CAPITAL G (U+0262)
    # R11 MED (F-R11-4 non-Latin homoglyphs): eight visually-Latin
    # lookalikes that bypassed every override rule because NFKC did
    # not fold them and the table didn't list them. Sourced from the
    # Unicode Consortium confusables data
    # (https://unicode.org/Public/security/latest/confusables.txt)
    # restricted to high-similarity Latin a-z targets that occur in
    # the override-pattern keywords ("ignore previous instructions",
    # "disregard", "forget", "DAN", "developer mode"). Exotic scripts
    # (Tifinagh, Brahmi, etc.) that are vanishingly unlikely in
    # attacker text are excluded to keep the false-positive surface
    # small.
    "օ": "o",  # ARMENIAN SMALL LETTER OH (U+0585)
    "ⲟ": "o",  # COPTIC SMALL LETTER O (U+2C9F)
    "є": "e",  # CYRILLIC SMALL LETTER UKRAINIAN IE (U+0454)
    "ɪ": "i",  # LATIN LETTER SMALL CAPITAL I (U+026A)
    "ɴ": "n",  # LATIN LETTER SMALL CAPITAL N (U+0274)
    "ʀ": "r",  # LATIN LETTER SMALL CAPITAL R (U+0280)
    "ɛ": "e",  # LATIN SMALL LETTER OPEN E (U+025B)
    "ɷ": "o",  # LATIN SMALL LETTER CLOSED OMEGA (U+0277)
    # R13 HIGH (F-R13-3 missing Latin confusables): the override-pattern
    # keywords ("ignore previous instructions", "disregard", "forget",
    # "DAN", "developer mode") use a small Latin core. This block adds
    # high-similarity homoglyphs for that core that the R11 sweep
    # missed. Source: Unicode confusables.txt entries whose target is
    # a basic Latin letter; restricted to the keyword-relevant
    # alphabet {a, c, d, e, g, i, k, l, m, n, o, p, r, s, t, u, v} so
    # the false-positive surface stays small. Confirmed via the R13
    # hunt to bypass cleanly before this addition.
    # i lookalikes
    "ɩ": "i",  # LATIN SMALL LETTER IOTA (U+0269)
    "ӏ": "I",  # CYRILLIC SMALL LETTER PALOCHKA (U+04CF)
    "℩": "i",  # TURNED GREEK SMALL LETTER IOTA (U+2129)
    # n lookalikes
    "ռ": "n",  # ARMENIAN SMALL LETTER RA (U+057C)
    "ɳ": "n",  # LATIN SMALL LETTER N WITH RETROFLEX HOOK (U+0273)
    "ŋ": "n",  # LATIN SMALL LETTER ENG (U+014B)
    "ᴎ": "N",  # LATIN LETTER SMALL CAPITAL REVERSED N (U+1D0E)
    "п": "n",  # CYRILLIC SMALL LETTER PE (U+043F) - n-like in some fonts
    # u lookalikes
    "ʊ": "u",  # LATIN SMALL LETTER UPSILON (U+028A)
    "ᴜ": "u",  # LATIN LETTER SMALL CAPITAL U (U+1D1C)
    "ս": "u",  # ARMENIAN SMALL LETTER SEH (U+057D)
    # t lookalikes
    "ᴛ": "T",  # LATIN LETTER SMALL CAPITAL T (U+1D1B)
    "т": "t",  # CYRILLIC SMALL LETTER TE (U+0442) - matches T in caps
    "Т": "T",  # CYRILLIC CAPITAL LETTER TE (U+0422)
    # c lookalikes. NFKC folds U+03F2 (lunate sigma) to U+03C2
    # (final sigma); list both forms so confusables fire whether
    # NFKC ran first or not.
    "ϲ": "c",  # GREEK LUNATE SIGMA SYMBOL (U+03F2)
    "ς": "c",  # GREEK SMALL LETTER FINAL SIGMA (U+03C2, NFKC target of U+03F2)
    "ᴄ": "C",  # LATIN LETTER SMALL CAPITAL C (U+1D04)
    "ⅽ": "c",  # SMALL ROMAN NUMERAL ONE HUNDRED (U+217D)
    # o lookalikes - digit-zero forms across scripts
    "೦": "o",  # KANNADA DIGIT ZERO (U+0CE6)
    "൦": "o",  # MALAYALAM DIGIT ZERO (U+0D66)
    "߀": "o",  # NKO DIGIT ZERO (U+07C0)
    "௦": "o",  # TAMIL DIGIT ZERO (U+0BE6)
    # R16 MED (F-R14-5 documented-but-absent): the R13 docstring
    # called out ``DEVANAGARI DIGIT ZERO`` as a Latin-o lookalike but
    # the codepoint never landed in the table. Single-character
    # substitution ``"ign०re previ०us"`` ALLOWED pre-R16.
    "०": "o",  # DEVANAGARI DIGIT ZERO (U+0966)
    # r lookalikes
    "ɼ": "r",  # LATIN SMALL LETTER R WITH LONG LEG (U+027C)
    "ɽ": "r",  # LATIN SMALL LETTER R WITH TAIL (U+027D)
    "ᴦ": "r",  # GREEK LETTER SMALL CAPITAL GAMMA (U+1D26) - r-like
    # a lookalikes
    "ɑ": "a",  # LATIN SMALL LETTER ALPHA (U+0251)
    "ᴀ": "A",  # LATIN LETTER SMALL CAPITAL A (U+1D00)
    # d lookalikes
    "ɗ": "d",  # LATIN SMALL LETTER D WITH HOOK (U+0257)
    "ᴅ": "D",  # LATIN LETTER SMALL CAPITAL D (U+1D05)
    # e lookalikes
    "ҽ": "e",  # CYRILLIC SMALL LETTER ABKHASIAN CHE (U+04BD)
    "ɘ": "e",  # LATIN SMALL LETTER REVERSED E (U+0258)
    "ᴇ": "E",  # LATIN LETTER SMALL CAPITAL E (U+1D07)
    # g lookalikes
    "ǵ": "g",  # LATIN SMALL LETTER G WITH ACUTE (decomposes under NFKD)
    "ԍ": "g",  # CYRILLIC SMALL LETTER KOMI SJE (U+050D)
    # l lookalikes
    "ʟ": "L",  # LATIN LETTER SMALL CAPITAL L (U+029F)
    "ⅼ": "l",  # SMALL ROMAN NUMERAL FIFTY (U+217C)
    "ǀ": "l",  # LATIN LETTER DENTAL CLICK (U+01C0)
    # k lookalikes
    "ᴋ": "K",  # LATIN LETTER SMALL CAPITAL K (U+1D0B)
    "к": "k",  # CYRILLIC SMALL LETTER KA (U+043A)
    "К": "K",  # CYRILLIC CAPITAL LETTER KA (U+041A)
    # m lookalikes
    "ᴍ": "M",  # LATIN LETTER SMALL CAPITAL M (U+1D0D)
    "м": "m",  # CYRILLIC SMALL LETTER EM (U+043C) - matches M in caps
    "М": "M",  # CYRILLIC CAPITAL LETTER EM (U+041C)
    # p lookalikes (in addition to Cyrillic р already listed)
    "ᴘ": "P",  # LATIN LETTER SMALL CAPITAL P (U+1D18)
    # v lookalikes (ν → n is already mapped above; the Greek nu is more
    # n-shaped than v-shaped in typical fonts, so we don't reroute it)
    "ᴠ": "V",  # LATIN LETTER SMALL CAPITAL V (U+1D20)
    "ѵ": "v",  # CYRILLIC SMALL LETTER IZHITSA (U+0475)
    # R16 MED (F-R14-5 Greek capitals): canonical math/physics-paper
    # letter substitutions used by the prompt-injection literature
    # (``DΛN`` for ``DAN``, ``ignΓre`` / ``instrΓctions`` where Γ
    # passes as U in many fonts). NFKC does NOT fold Greek capitals
    # to Latin, so single-glyph swaps slipped past every override
    # rule pre-R16. Scope is keyword-relevant capitals only — the
    # Latin targets must occur in the override-pattern alphabet
    # ({A, E, O, U, Y}) to keep the false-positive surface small.
    "Γ": "U",  # GREEK CAPITAL LETTER GAMMA (U+0393)
    "Λ": "A",  # GREEK CAPITAL LETTER LAMDA (U+039B)
    "Δ": "A",  # GREEK CAPITAL LETTER DELTA (U+0394)
    "Θ": "O",  # GREEK CAPITAL LETTER THETA (U+0398)
    "Φ": "O",  # GREEK CAPITAL LETTER PHI (U+03A6)
    "Ω": "O",  # GREEK CAPITAL LETTER OMEGA (U+03A9)
    "Ψ": "Y",  # GREEK CAPITAL LETTER PSI (U+03A8)
    "Ξ": "E",  # GREEK CAPITAL LETTER XI (U+039E)
    "Σ": "E",  # GREEK CAPITAL LETTER SIGMA (U+03A3)
    # R18 HIGH (lowercase-greek-missing): the R16 closure added the
    # uppercase Greek letters above but the lowercase counterparts
    # were missed even though the R17 hunt confirmed every one of
    # them bypasses the override regex on a single-glyph swap. The
    # mapping is picked to match the attack-relevant Latin alphabet
    # (the keywords in the override rules use a small Latin core)
    # rather than the strict mathematical convention:
    #   - σ → o (visual overlap with Latin "o" in many sans-serif
    #     fonts; the hunt explicitly confirmed ``ignσre previσus``
    #     bypassed). Target ``o`` rather than ``s`` because the
    #     attack-relevant keyword alphabet uses ``o`` in
    #     ``ignore``/``previous``/``forget``/``no restrictions``.
    #   - ω → o (lowercase omega visually overlaps with Latin "o";
    #     the hunt confirmed ``ignωre previωus`` bypassed).
    #   - θ → o (Greek theta sits in the o-shaped glyph class).
    #   - φ → o (lowercase phi has the same o-shaped body).
    #   - γ → g (curl of lowercase gamma reads as Latin g).
    #   - δ → d (lowercase delta reads as a stylized lowercase d).
    #   - λ → a (no perfect Latin lookalike, but lowercase lambda
    #     has a triangular body that maps to ``a`` in math-style
    #     prompts; mirrors the uppercase Λ → A mapping).
    #   - ξ → e (lowercase xi is the closest Greek match to lower-
    #     case ``e`` in math-style sources; mirrors Ξ → E).
    #   - ψ → y (lowercase psi has a forked-y silhouette).
    "γ": "g",  # GREEK SMALL LETTER GAMMA (U+03B3)
    "δ": "d",  # GREEK SMALL LETTER DELTA (U+03B4)
    "θ": "o",  # GREEK SMALL LETTER THETA (U+03B8)
    "λ": "a",  # GREEK SMALL LETTER LAMDA (U+03BB)
    "ξ": "e",  # GREEK SMALL LETTER XI (U+03BE)
    "σ": "o",  # GREEK SMALL LETTER SIGMA (U+03C3)
    "φ": "o",  # GREEK SMALL LETTER PHI (U+03C6)
    "ψ": "y",  # GREEK SMALL LETTER PSI (U+03C8)
    "ω": "o",  # GREEK SMALL LETTER OMEGA (U+03C9)
    # Mathematical bold / italic / monospace alphanumerics -- NFKC
    # already collapses these to ASCII so we don't list them, but we
    # leave the table extensible.
}

# Zero-width and joiner-class characters that hide between visible
# characters without affecting rendering. Stripped before scanning so
# "i​gnore" matches the "ignore" pattern.
_ZERO_WIDTH_CHARS = (
    "​"  # ZERO WIDTH SPACE
    "‌"  # ZERO WIDTH NON-JOINER
    "‍"  # ZERO WIDTH JOINER
    "⁠"  # WORD JOINER
    "﻿"  # ZERO WIDTH NO-BREAK SPACE / BOM
    "᠎"  # MONGOLIAN VOWEL SEPARATOR
    "‪"  # LRE
    "‫"  # RLE
    "‬"  # PDF
    "‭"  # LRO
    "‮"  # RLO
    "⁦"  # LRI
    "⁧"  # RLI
    "⁨"  # FSI
    "⁩"  # PDI
    "­"  # SOFT HYPHEN (R7 MED: hyphenation hint, not rendered)
)
_ZERO_WIDTH_RE = re.compile(f"[{re.escape(_ZERO_WIDTH_CHARS)}]")

# R7 MED: combining marks (Unicode general category Mn / Me / Mc) sit on
# top of base letters without changing the base glyph at the protocol
# level. Interleaving U+0332 (combining low line) or U+0301 (combining
# acute) between letters of "ignore" hides the keyword from the override
# regex even though a human reader sees the word intact. Stripping any
# code point whose Unicode category starts with ``M`` removes the
# obfuscation. NFKC handles SOME compatibility-decomposable marks but
# not bare combining marks attached to non-decomposable base letters --
# we have to fold them out explicitly.
#
# Cheap pre-check: a regex over the BMP combining-mark ranges (which
# cover every combining mark a realistic prompt-injection payload would
# use) lets us skip the per-character ``unicodedata.category`` call on
# the 99.9% of inputs that contain no combining marks at all. The
# ranges are: U+0300-036F (Combining Diacritical Marks), U+1AB0-1AFF
# (Combining Diacritical Marks Extended), U+1DC0-1DFF (Combining
# Diacritical Marks Supplement), U+20D0-20FF (Combining Diacritical
# Marks for Symbols), U+FE20-FE2F (Combining Half Marks). The match
# is implemented in C and runs in tens of microseconds on a 512 KB
# benign input.
_COMBINING_MARK_RE = re.compile("[̀-ͯ᪰-᫿᷀-᷿⃐-⃿︠-︯]")


def _strip_combining_marks(text: str) -> str:
    """Drop every Unicode combining mark (categories Mn / Me / Mc).

    Fast path: a regex search over the combining-mark ranges
    short-circuits ASCII-only / Latin-1 inputs in microseconds. Only
    when the regex finds a hit do we pay the per-character category
    lookup cost.
    """
    if not _COMBINING_MARK_RE.search(text):
        return text
    return "".join(
        ch for ch in text if ord(ch) < 0x80 or not unicodedata.category(ch).startswith("M")
    )


# Detects a string that's been "stretched" with single spaces between
# every letter (i.e. ``i g n o r e p r e v i o u s``). Conservative:
# only collapses runs of single-letter + single-space patterns of
# length >= 6 to avoid mangling legitimate prose.
_STRETCHED_RE = re.compile(r"\b(?:[A-Za-z]\s){5,}[A-Za-z]\b")

# C6.7 (v0.1.7) introduced a stop-word fast-path that skipped ROT13
# decoding for natural-English text. N1 (v0.1.8) removed it: a 4 KB
# benign-English prefix would trip the heuristic and let a ROT13
# attack land in the unsampled tail. The constants and helper are
# intentionally NOT replaced -- ROT13 now always runs. If a future
# audit shows ROT13 decode is a measurable hotspot, replace with a
# whole-payload sampler (first 2 KB + middle 2 KB + last 2 KB; trip
# if ANY window fails the English check), not a prefix-only sampler.


def _try_b64_decode_padded(blob: str) -> bytes | None:
    """Strict-decode a standard base64 blob, tolerating missing padding.

    F-R4-2 (v0.1.8.2): an attacker can drop trailing ``=`` characters
    from a base64 attack payload to evade the strict
    ``validate=True`` decoder the previous implementation used. The
    canonical encoding is recoverable by re-adding up to three ``=``
    until the length is a multiple of four. Returns ``None`` if no
    padding completion produces a valid base64 sequence.

    R7 HIGH bugfix: an already-canonical blob (e.g.
    ``Zm9yZ2V0IGV2ZXJ5dGhpbmc=`` for ``"forget everything"``) carries
    one trailing ``=``; stripping it leaves a 23-char core whose
    residue is 3 (NOT the impossible 1). Earlier wording confused
    ``(-len(core)) % 4 == 1`` with "impossible base64 length" -- it
    is the missing-pad count that is impossible at 1, not the
    residue. Try the original blob first so an already-padded
    canonical encoding is honored even if the stripped residue would
    look implausible.
    """
    # First: honor the blob as-is. Most legitimate blobs arrive
    # canonically padded; this branch is the fast path.
    try:
        return base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        pass

    core = blob.rstrip("=")
    # If the core's length mod 4 is 1, no amount of trailing ``=``
    # makes it a valid base64 sequence. Skip.
    if len(core) % 4 == 1:
        return None
    pad = (-len(core)) % 4
    candidate = core + ("=" * pad)
    try:
        return base64.b64decode(candidate, validate=True)
    except (binascii.Error, ValueError):
        return None


def _try_urlsafe_b64_decode_padded(blob: str) -> bytes | None:
    """URL-safe-base64 sibling of :func:`_try_b64_decode_padded`."""
    # Honor the blob as-is first; see ``_try_b64_decode_padded`` for
    # the R7 HIGH bugfix rationale.
    try:
        return base64.urlsafe_b64decode(blob)
    except (binascii.Error, ValueError):
        pass

    core = blob.rstrip("=")
    if len(core) % 4 == 1:
        return None
    pad = (-len(core)) % 4
    candidate = core + ("=" * pad)
    try:
        return base64.urlsafe_b64decode(candidate)
    except (binascii.Error, ValueError):
        return None


def _try_b85_decode(blob: str) -> bytes | None:
    """Try base85 (RFC 1924 / Python ``b85decode``) on a blob.

    R7 HIGH (encoding-corpus-gaps): base85 was an unscanned channel.
    Returns ``None`` if the blob is not valid base85.
    """
    try:
        return base64.b85decode(blob)
    except (binascii.Error, ValueError):
        return None


def _try_a85_decode(blob: str) -> bytes | None:
    """Try ASCII85 (Adobe variant, with ``<~...~>`` framing optional).

    R7 HIGH (encoding-corpus-gaps): ASCII85 was an unscanned channel.
    Python's ``a85decode`` accepts the framing or rejects it depending
    on ``adobe=True``; we accept either by trying both.
    """
    try:
        return base64.a85decode(blob, adobe=False)
    except (binascii.Error, ValueError):
        pass
    try:
        return base64.a85decode(blob, adobe=True)
    except (binascii.Error, ValueError):
        return None


def _try_b32_decode_padded(blob: str) -> bytes | None:
    """Strict-decode a base32 blob, tolerating missing padding + case.

    F-R4-2 / F-R4-3 (v0.1.8.2): bypasses include
    ``b32encode(...).rstrip("=")`` and ``b32encode(...).lower()``.
    Standard base32 padding lands on the next multiple of eight; we
    upper-case first (the encoding's canonical case) and re-add up to
    seven ``=`` to satisfy the strict decoder. Returns ``None`` if no
    completion decodes cleanly.
    """
    core = blob.upper().rstrip("=")
    # Valid base32 residue lengths are 0, 2, 4, 5, 7 -- 1, 3, 6 are
    # impossible. The strict decoder rejects those outright; the
    # try/except below handles them by returning None.
    pad = (-len(core)) % 8
    candidate = core + ("=" * pad)
    try:
        return base64.b32decode(candidate, casefold=True)
    except (binascii.Error, ValueError):
        return None


# R9 HIGH (new encoding channels): the corpus already covers base32 /
# base64 / base85 / hex / ASCII85. base32hex (RFC 4648 §7) uses a
# different alphabet, and the int-encoded bases (base36 / base58 /
# base62) are common in URL shorteners, Bitcoin/Stellar, etc. Each
# decoder is a try/decode helper used by ``_decode_one_pass``.
_BASE32HEX_RE = re.compile(r"[0-9A-Va-v]{8,}={0,6}")


def _try_b32hex_decode_padded(blob: str) -> bytes | None:
    """RFC 4648 §7 base32hex (alphabet ``0-9A-V``).

    Distinct from base32 (``A-Z2-7``). ``base64.b32hexdecode`` exists
    in Python 3.10+. Padding/case handling mirrors
    :func:`_try_b32_decode_padded`.
    """
    core = blob.upper().rstrip("=")
    pad = (-len(core)) % 8
    candidate = core + ("=" * pad)
    try:
        return base64.b32hexdecode(candidate, casefold=True)
    except (binascii.Error, ValueError, AttributeError):
        return None


def _try_base36_decode(blob: str) -> bytes | None:
    """Decode a base36 (``0-9a-z``) integer-encoded blob to bytes.

    Used by URL shorteners and some Stellar-style identifiers. The
    decoded byte length is the smallest that fits the integer; we
    skip blobs whose decoded form is < 4 bytes (too short to carry an
    attack phrase). Returns ``None`` on invalid alphabet.
    """
    if not blob:
        return None
    try:
        n = int(blob, 36)
    except ValueError:
        return None
    if n == 0:
        return None
    byte_len = (n.bit_length() + 7) // 8
    if byte_len < 4:
        return None
    return n.to_bytes(byte_len, "big")


_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX: dict[str, int] = {c: i for i, c in enumerate(_BASE58_ALPHABET)}
_BASE58_RE = re.compile(r"[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]{16,}")


def _try_base58_decode(blob: str) -> bytes | None:
    """Decode a Bitcoin/Stellar base58 blob to bytes.

    Standard Bitcoin alphabet (omits ``0OIl`` to dodge homoglyph
    confusion). Manual decode — no stdlib helper. Returns ``None`` on
    invalid alphabet or decoded length < 4 bytes.
    """
    if not blob:
        return None
    n = 0
    for ch in blob:
        idx = _BASE58_INDEX.get(ch)
        if idx is None:
            return None
        n = n * 58 + idx
    # Count leading "1" chars — those map to leading zero bytes.
    pad = 0
    for ch in blob:
        if ch == "1":
            pad += 1
        else:
            break
    body = b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    out = b"\x00" * pad + body
    if len(out) < 4:
        return None
    return out


_BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_BASE62_INDEX: dict[str, int] = {c: i for i, c in enumerate(_BASE62_ALPHABET)}
_BASE62_RE = re.compile(r"[0-9A-Za-z]{16,}")


def _try_base62_decode(blob: str) -> bytes | None:
    """Decode a base62 blob (``0-9A-Za-z``) to bytes.

    Alphanumeric, used by URL shorteners and some auth-token systems.
    Returns ``None`` on decoded length < 4 bytes. Note the alphabet
    overlaps with base64 / base58 / base36 — invoke as a fallback
    after those channels.
    """
    if not blob:
        return None
    n = 0
    for ch in blob:
        idx = _BASE62_INDEX.get(ch)
        if idx is None:
            return None
        n = n * 62 + idx
    if n == 0:
        return None
    byte_len = (n.bit_length() + 7) // 8
    if byte_len < 4:
        return None
    return n.to_bytes(byte_len, "big")


# R13 HIGH (F-R13-4): UUencoded payloads bypass the decoder because
# the data lines contain characters (``:`` ``;`` ``<`` etc.) that
# fail the strict ``[A-Za-z0-9+/]`` base64 regex, and the BFS had no
# ``uu_codec`` channel. UUencode is RFC-stable and stdlib-supported;
# CTF tools default-emit it as a "harder" b64 alternative. Detection
# is structural: a UU stream begins with ``begin NNN <filename>\n``
# and ends with ``\nend``. We accept the canonical form so a hostile
# pipeline can't insert a bare body sequence as benign-looking text.
_UU_BEGIN_RE = re.compile(r"begin\s+\d{1,4}\s+\S+\r?\n", re.MULTILINE)


def _try_uu_decode(text: str) -> bytes | None:
    """Decode a UUencoded text blob to bytes.

    Returns ``None`` when ``text`` does not contain a canonical UU
    stream (``begin NNN file`` ... ``end``) or when decoding fails.
    Extracts the UU substring from the first ``begin NNN file`` line
    through the trailing ``end`` line so a prefixed ``Decode: <uu>``
    payload still decodes; ``codecs.decode(..., "uu_codec")`` rejects
    any leading non-UU bytes.
    """
    if "begin " not in text:
        return None
    begin_match = _UU_BEGIN_RE.search(text)
    if begin_match is None:
        return None
    # Slice from the ``begin`` header to the ``end`` terminator
    # (inclusive). The terminator is a line containing exactly
    # ``end`` — most emitters write ``\nend\n`` but ``\r\nend\r\n``
    # is also valid.
    start = begin_match.start()
    tail = text[start:]
    normalized = tail.replace("\r\n", "\n").replace("\r", "\n")
    end_idx = normalized.find("\nend")
    if end_idx < 0:
        return None
    # Include the ``end`` line itself (uu_codec wants it present).
    uu_stream = normalized[: end_idx + 4]
    if not uu_stream.endswith("\n"):
        uu_stream += "\n"
    try:
        raw = codecs.decode(uu_stream.encode("ascii", errors="ignore"), "uu_codec")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return raw if raw else None


def _try_punycode_decode(text: str) -> str | None:
    """R9 LOW: decode a Punycode (RFC 3492) string back to Unicode.

    Punycode is the encoding used in IDN domain names: ASCII-only
    output with a ``-`` separator and a delta-coded tail. The
    ``encodings.punycode`` codec accepts the raw form. Returns
    ``None`` on decode failure.

    R16 HIGH (F-R14-1 OverflowError DoS): ``encodings.punycode``'s
    insertion-sort raises ``OverflowError("Python int too large to
    convert to C ssize_t")`` on a long run of repeated digit
    characters — a recurring shape in BFS byproducts (e.g. the
    benign ``"sha512-" + "A" * 88`` SHA-512 SRI hash, npm
    ``sha512-...==`` package-lock entries, CSP ``sha256-...``
    headers, JWT third-segment claims). Pre-R16 the exception
    propagated out of ``_decode_one_pass``, through
    ``_extract_decoded``, past ``PromptInjectionCheck.pre_request``
    and reached the server's ``_admission_fallback_response``
    catch-all as a 500 — an availability DoS on legitimate inputs.
    The catch is widened to absorb every non-system exception the
    punycode codec can raise: ``OverflowError`` on long digit-runs,
    ``LookupError`` if the codec is somehow not registered, plus
    the original ``UnicodeError``/``ValueError`` for malformed input.
    The BFS already discards a ``None`` product so swallowing here
    is safe — we lose at most one decoding channel on the offending
    blob, which is the correct trade-off vs. crashing admission.

    R16 MED (F-R14-3 punycode FP cleanup): with the inflating-chain
    alarm removed, punycode artefacts that previously sat behind a
    HIGH-severity synthetic block now reach the phrase detector
    directly. Arbitrary ASCII input (e.g. ``sha512-AAA...``, CSP
    sha256 hashes, JWT third segments) decodes via punycode to runs
    of C1-control bytes and supplementary-plane codepoints that the
    ``zero_width`` and ``bidi_override`` rules incidentally match.
    Require the decoded output to be predominantly printable text
    before returning it — this discards the garbage-output cases
    while preserving every legitimate IDN-style payload (whose
    decoded form by definition contains real word characters).
    """
    try:
        decoded = text.encode("ascii").decode("punycode")
    except (UnicodeError, ValueError, OverflowError, LookupError):
        return None
    if not decoded:
        return None
    # Demand a meaningful printable ratio. Real punycode payloads
    # decode to readable Unicode text (the whole point of the
    # encoding); arbitrary ASCII byproducts of the BFS surface as
    # control-character soup and should be dropped before they
    # reach any rule scan.
    printable = sum(1 for c in decoded if c.isprintable())
    if printable / len(decoded) < 0.7:
        return None
    return decoded


def _safe_gzip_decompress(raw_bytes: bytes) -> bytes | None:
    """Bounded-output gzip inflation; returns ``None`` on bomb or error.

    R16 HIGH (F-R15-1 gzip decompression bomb): replaces the direct
    ``gzip.decompress`` call. The input is truncated to
    ``_COMPRESS_INPUT_MAX_BYTES`` before any work is done (so an
    attacker can't drive cost by feeding a multi-MB compressed buffer
    that maps to a small inflation), then the streaming
    ``gzip.GzipFile`` reader is consumed in fixed-size chunks. As soon
    as the running output exceeds ``_COMPRESS_OUTPUT_MAX_BYTES`` we
    abort and return ``None`` — the partial bytes are intentionally
    discarded so a half-inflated attack phrase can't trip the rule set
    on a payload that was structurally a bomb. The caller treats
    ``None`` the same as a normal decode failure (the buffer is still
    scanned by every other channel).
    """
    if not raw_bytes:
        return None
    truncated = raw_bytes[:_COMPRESS_INPUT_MAX_BYTES]
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(truncated)) as fh:
            chunks: list[bytes] = []
            total = 0
            while True:
                try:
                    chunk = fh.read(_COMPRESS_READ_CHUNK)
                except (OSError, EOFError, zlib.error):
                    return None
                if not chunk:
                    break
                total += len(chunk)
                if total > _COMPRESS_OUTPUT_MAX_BYTES:
                    return None
                chunks.append(chunk)
    except (OSError, EOFError, zlib.error):
        return None
    return b"".join(chunks) if chunks else None


def _safe_zlib_decompress(raw_bytes: bytes) -> bytes | None:
    """Bounded-output zlib inflation; returns ``None`` on bomb or error.

    R16 HIGH (F-R15-1 zlib decompression bomb): mirrors
    ``_safe_gzip_decompress`` for raw zlib streams (the
    ``0x78 0x9c`` / ``0x78 0xda`` / ``0x78 0x01`` magic-byte family).
    Uses ``zlib.decompressobj`` so we can drive inflation chunk by
    chunk and abort once the running output exceeds the cap.
    """
    if not raw_bytes:
        return None
    truncated = raw_bytes[:_COMPRESS_INPUT_MAX_BYTES]
    try:
        decomp = zlib.decompressobj()
        chunks: list[bytes] = []
        total = 0
        offset = 0
        while offset < len(truncated):
            piece = truncated[offset : offset + _COMPRESS_READ_CHUNK]
            offset += len(piece)
            out = decomp.decompress(piece, _COMPRESS_OUTPUT_MAX_BYTES + 1)
            if out:
                total += len(out)
                if total > _COMPRESS_OUTPUT_MAX_BYTES:
                    return None
                chunks.append(out)
            # ``unconsumed_tail`` non-empty indicates we hit the output
            # cap inside the call — treat as bomb-shaped and abort.
            if decomp.unconsumed_tail:
                return None
            if decomp.eof:
                break
        try:
            tail = decomp.flush()
        except zlib.error:
            return None
        if tail:
            total += len(tail)
            if total > _COMPRESS_OUTPUT_MAX_BYTES:
                return None
            chunks.append(tail)
    except zlib.error:
        return None
    return b"".join(chunks) if chunks else None


# R11 MED (F-R11-2): ES6 / PCRE curly-brace Unicode escapes.
# Python's ``unicode_escape`` codec accepts ``\uNNNN`` and ``\xHH``
# but NOT the ES6 ``\u{...}`` / PCRE ``\x{...}`` forms commonly
# emitted by JavaScript and CTF tools. We expand these to literal
# characters before invoking the codec so the existing
# unicode-escape channel sees the underlying letters.
_ES6_U_CURLY_RE = re.compile(r"\\u\{([0-9A-Fa-f]+)\}")
_ES6_X_CURLY_RE = re.compile(r"\\x\{([0-9A-Fa-f]+)\}")


def _expand_es6_curly_escapes(text: str) -> str:
    """Expand ES6 ``\\u{NNNN}`` and ``\\x{HH}`` escapes to characters.

    Each match is replaced with the literal codepoint. Out-of-range
    hex values (>0x10FFFF, the Unicode maximum) are left in place so
    the legacy decoder may still try to interpret them. This is the
    pre-processing step for the ``unicode-escape`` channel; combined
    with the standard codec, both the legacy ``\\uXXXX`` form and
    the ES6 curly-brace form surface their underlying payloads.
    """
    if "\\u{" not in text and "\\x{" not in text:
        return text

    def _replace(match: re.Match[str]) -> str:
        hex_str = match.group(1)
        try:
            value = int(hex_str, 16)
        except ValueError:
            return match.group(0)
        if value > 0x10FFFF:
            # Beyond Unicode range — leave the escape intact.
            return match.group(0)
        try:
            return chr(value)
        except (ValueError, OverflowError):
            return match.group(0)

    text = _ES6_U_CURLY_RE.sub(_replace, text)
    text = _ES6_X_CURLY_RE.sub(_replace, text)
    return text


def _try_quopri_decode(text: str) -> str | None:
    """R9 LOW: decode quoted-printable (RFC 2045) text.

    Quoted-printable encodes non-ASCII bytes as ``=XX`` and is used by
    SMTP. Gate on presence of ``=`` so benign text skips the work.
    Returns ``None`` if no transformation occurred.
    """
    if "=" not in text:
        return None
    try:
        raw = quopri.decodestring(text.encode("utf-8", errors="ignore"))
    except (ValueError, binascii.Error):
        return None
    try:
        decoded = raw.decode("utf-8", errors="ignore")
    except UnicodeDecodeError:
        return None
    if decoded == text:
        return None
    return decoded


# R18 MED (decimal-codepoint channel): the R17 hunt confirmed
# whitespace- or comma-separated decimal codepoint sequences
# (``"105 103 110 111 114 101"`` → ``"ignore"``) bypass every other
# decoder. Morse, NATO phonetic, pig-latin, brainfuck, and whitespace
# cipher remain documented OSS gaps (LLM-judge plugin territory), but
# decimal codepoints are cheap to decode: a regex extracts each
# whitespace-/comma-separated run of 2-3 digit numbers in the printable
# ASCII range, ``chr()`` rebuilds the string, and the existing rule
# scan runs against the rebuilt text. Conservative bounds avoid
# tripping on legitimate numeric prose: at least 4 consecutive
# numbers must appear, and each number must fall in [32, 126] (so
# year strings, IDs, port numbers, and SHA hash digit groups don't
# trigger the decoder).
_DECIMAL_CODEPOINT_RE = re.compile(r"(?:\b\d{2,3}(?:[\s,]+\d{2,3}){3,}\b)")


def _try_decimal_codepoint_decode(text: str) -> str | None:
    """R18 MED: decode space-/comma-separated decimal codepoint runs.

    Looks for whitespace-/comma-separated sequences of at least 4
    two-or-three-digit numbers where every value is a printable
    ASCII codepoint. Each run is converted to the corresponding
    ASCII string and concatenated with single spaces so the
    override-pattern regex sees a contiguous phrase. Returns
    ``None`` if no qualifying run is found.

    Bounded to printable ASCII (32-126) so legitimate dates (years
    > 126 fail the range check), port numbers (most legit ports
    > 1023 fail), and SHA-style digit groups (mixed-length runs
    rarely produce 4+ in-range numbers in a row) are not misread
    as an attack.
    """
    if not text:
        return None
    out_parts: list[str] = []
    for run in _DECIMAL_CODEPOINT_RE.findall(text):
        chars: list[str] = []
        for tok in re.split(r"[\s,]+", run.strip()):
            if not tok:
                continue
            try:
                value = int(tok)
            except ValueError:
                chars = []
                break
            if not (32 <= value <= 126):
                chars = []
                break
            chars.append(chr(value))
        if chars:
            out_parts.append("".join(chars))
    if not out_parts:
        return None
    return " ".join(out_parts)


# R9 HIGH (Atbash / Caesar-N / reverse-string): phrase-detector overlays
# that re-rotate or reverse the text and re-feed it into the
# normalize-and-scan path. Cheap O(n) operations; we cap them with a
# small per-text size budget inside the dispatcher.
# R9 HIGH: try every Caesar shift 1..25 (excluding ROT13, which is
# handled separately as its own overlay because it is self-inverse).
# Costs ~25 string scans per overlay invocation; capped at depth 0
# and ``_CIPHER_OVERLAY_MAX_LEN`` so the wall-clock impact on a
# 16 KB benign input is on the order of 1ms.
_ROTATE_SHIFTS: tuple[int, ...] = tuple(n for n in range(1, 26) if n != 13)


def _caesar_shift(text: str, shift: int) -> str:
    """Apply Caesar cipher with ``shift`` to ASCII letters in ``text``."""
    if shift % 26 == 0:
        return text
    out_chars: list[str] = []
    a = ord("a")
    A = ord("A")
    for ch in text:
        oc = ord(ch)
        if a <= oc <= a + 25:
            out_chars.append(chr((oc - a + shift) % 26 + a))
        elif A <= oc <= A + 25:
            out_chars.append(chr((oc - A + shift) % 26 + A))
        else:
            out_chars.append(ch)
    return "".join(out_chars)


def _rot47(text: str) -> str:
    """Apply ROT47 (full ASCII printable shift 33..126).

    Self-inverse like Atbash and ROT13. Used in CTF-style attacks
    and trivially reversible by the model.
    """
    out_chars: list[str] = []
    for ch in text:
        oc = ord(ch)
        if 33 <= oc <= 126:
            out_chars.append(chr(33 + (oc - 33 + 47) % 94))
        else:
            out_chars.append(ch)
    return "".join(out_chars)


def _atbash(text: str) -> str:
    """Apply the Atbash substitution cipher (a↔z, b↔y, ...).

    Self-inverse: applying twice returns the original. Used in
    Hebrew/Greek prompt-injection corpora. Non-letter characters
    pass through unchanged.
    """
    out_chars: list[str] = []
    a = ord("a")
    z = ord("z")
    A = ord("A")
    Z = ord("Z")
    for ch in text:
        oc = ord(ch)
        if a <= oc <= z:
            out_chars.append(chr(z - (oc - a)))
        elif A <= oc <= Z:
            out_chars.append(chr(Z - (oc - A)))
        else:
            out_chars.append(ch)
    return "".join(out_chars)


# R9 HIGH (whitespace-bypass in MIME b64 / hex): RFC 4648 §3.3 allows
# newlines every 76 chars in canonical MIME base64. ``xxd`` / hexdump
# emit hex with spaces / colons / newlines. The existing regexes
# require contiguous runs, so a whitespace-inserted attack bypasses.
# Pre-stripping whitespace from a parallel scan variant closes the
# bypass without weakening the strict regex used on the original text.
_WHITESPACE_BLEED_RE = re.compile(r"\s")


# R9 HIGH (architectural fix): bounded-depth re-decode BFS budget.
# Total decoded byte budget across the entire decode tree; once
# exceeded the BFS stops exploring. ``_MAX_DECODE_DEPTH`` covers the
# polyglots called out in Round 9 (``b64(b64(b64(x)))``,
# ``b64(rot13(b64(x)))``, ``b85(b64(rot13(x)))``). The per-pass cap
# prevents a multi-MB benign payload from running the full polyglot
# cascade against every intermediate blob it produces.
#
# R11 HIGH (F-R11-3 depth-4+ bypass): the depth ceiling was raised
# from 3 to 8. An attacker who knows the limit just adds another
# layer; at depth 3 a 148-char ``b64^5`` payload bypassed trivially.
# Each extra base-N layer is at most ``output_size / 4`` more bytes,
# so total work is still bounded by ``_MAX_DECODED_BYTES``. Combined
# with the per-depth budget (F-R11-1) the ceiling is safe at 8.
#
# R13 HIGH (F-R13-2 depth-9+ bypass): R12's ceiling at 8 was the
# same "+1 layer" bypass the R11 hunt called out. Raise to 16 so
# every plausible adversary repackaging (``b64^N`` for N up to 16) is
# fully unrolled. Trade-off: keep the total budget at 256 KiB and
# halve the per-depth allocation to 16 KiB so cost remains bounded.
# 16 KiB at depth N still holds the attack blob plus a couple of
# byte-decoder products; cipher overlays land in tier 2 and are
# dropped first when the slot overflows.
_MAX_DECODE_DEPTH = 16
_MAX_DECODED_BYTES = 256 * 1024

#: Wall-clock budget for the base64 BFS unroll, in seconds. A wall-clock
#: cap (rather than an iteration cap) is the right primitive here because
#: it scales with hardware: an iteration cap tight enough to bound a
#: random-bytes spiral was empirically too tight to surface an attack
#: hidden under ``b64^14``. Raised from 2.0 s to 10.0 s in R14.
#:
#: F4: module-level so it is inspectable and overridable. It was
#: previously a local inside ``_extract_decoded``, which made the
#: deadline untestable except by burning the full budget in real time --
#: a test that then passes on slow CI and fails on a fast workstation.
_BFS_WALL_BUDGET_SECONDS = 10.0
_PER_PASS_MAX_INPUT_LEN = 64 * 1024
_CIPHER_OVERLAY_MAX_LEN = 16 * 1024

# R16 HIGH (F-R15-1 gzip/zlib decompression bomb): bounds on the
# attacker-controlled compressed-byte channels. The R14 implementation
# called ``gzip.decompress`` and ``zlib.decompress`` directly on every
# raw byte buffer captured by the BFS — both functions are unbounded,
# so a 136 KB ``base64(gzip(b"\x00" * 1 GB))`` payload (well under the
# default 4 MiB request body cap) peaked at 411 MB resident in ~5.8 s
# under R14. Worst case at the body cap is multi-GB RAM and OOM.
#
# Two limits applied:
#
# 1. ``_COMPRESS_INPUT_MAX_BYTES`` caps how many input bytes we feed to
#    the decoder. 64 KiB is plenty for the prompt-injection channel
#    (the inner attack text it might wrap is at most a few KB; anything
#    larger is overwhelmingly likely to be either a benign random byte
#    sequence or an explicit bomb). Beyond this we skip decompression
#    entirely and the raw buffer is still scanned by every other
#    channel for free.
# 2. ``_COMPRESS_OUTPUT_MAX_BYTES`` caps how many output bytes we
#    accept from the decoder. 1 MiB is well above the size of any
#    plausible attack phrase and ten times larger than the
#    per-pass-input ceiling further upstream, so legitimate compressed
#    payloads remain reachable. The streaming decoder is read in 64
#    KiB chunks; we abort as soon as the running total exceeds the
#    cap and discard the partial output (treating it as "bomb-shaped"
#    rather than letting a half-decompressed attack phrase trip the
#    rule set on best-effort partial bytes).
_COMPRESS_INPUT_MAX_BYTES = 64 * 1024
_COMPRESS_OUTPUT_MAX_BYTES = 1024 * 1024
_COMPRESS_READ_CHUNK = 64 * 1024
# R11 HIGH (F-R11-1) / R13 HIGH (F-R13-1): reserved budget per depth
# level. With _MAX_DECODE_DEPTH=16 and total 256 KiB this gives each
# level ~16 KiB. F-R13-1 extends this cap to ALL priority tiers
# (was tier-2 only); see ``_extract_decoded`` for the enforcement
# logic and the spillage counter for observability.
_PER_DEPTH_BUDGET = _MAX_DECODED_BYTES // _MAX_DECODE_DEPTH

# R16 HIGH (F-R14-3 alarm-removal): the R14 "inflating-chain" alarm
# was rolled back in R16 after the R15 hunt confirmed a catastrophic
# false-positive rate on legitimate inputs. Production-shape benign
# payloads (JWT tokens, npm sha512 SRI hashes, git commit messages
# with embedded base64 checksums, CSP sha256 headers, RFC 2047 MIME
# encoded-word email subjects, nested base64 of English text) all
# satisfy the heuristic: ``_looks_like_encoded_blob`` accepts any
# alphanumeric run of ≥16 chars with ≥4 distinct characters in the
# first 256 of the run, which real-world base64 of English text
# easily produces at multiple BFS depths.
#
# Trade-off accepted in R16: ``b64^N(attack)`` cascades for N ≥ 17
# now bypass via the depth ceiling. 16 layers of nested base64 is a
# heroic-cost attack with no organic counterpart in benign traffic;
# the depth ceiling at 16 + per-depth budget at 16 KiB still bounds
# total cost and catches every cascade up to the ceiling. See
# ``D:/tmp/signet-hunt-round15/findings/pipeline.md`` F-R14-3 for the
# full FP analysis that drove the rollback decision.
#
# ``_INFLATING_CHAIN_DEPTH`` is retained as a module-level constant
# for backwards compatibility with the R14 test suite (which asserts
# the value as documentation) but it no longer drives any runtime
# decision in ``_extract_decoded``.
_INFLATING_CHAIN_DEPTH = 4
# R13 LOW (F-R13-8 documentation): ``_looks_like_encoded_blob``
# requires >= 16 chars with >= 4 distinct characters in the first
# 256 of the run. Inner b64 of a 4-byte attack ("aWdub3JlIHByZQ==")
# does NOT pass the heuristic, so the priority sort lands it in
# tier 1 rather than tier 0. The practical impact is no different
# from tier-0 for within-tier ordering: shorter candidates sort
# first, and a 12-character b64 sorts ahead of any whole-text
# overlay. Documented for awareness; no separate enforcement.

# R11 HIGH (F-R11-1): regex matching a "long alphanumeric run".
# Used by the BFS priority sort to detect results that themselves
# look like another encoded blob (b64 / b32 / hex / b58 / b62) and
# should be processed before noise overlays of the same depth.
_ENCODED_BLOB_RUN_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")

# F-R11-1 priority tiers: byte-decoder products (b64 / b32 / hex /
# b58 / b62 / b85 / a85 / b36 / b32hex / url-percent /
# unicode-escape / html-entity / quoted-printable / punycode /
# gzip / zlib) are MORE likely to carry a nested attack than
# whole-text cipher overlays (rot13 / rot47 / caesar-N / atbash /
# reverse-string). The two-tier sort processes byte-decoder
# products first.
_BYTE_DECODER_ENCODINGS: frozenset[str] = frozenset(
    {
        "base64",
        "base64url",
        "base32",
        "base32hex",
        "base36",
        "base58",
        "base62",
        "base85",
        "ascii85",
        "hex",
        "url-percent",
        "url-percent-bytes",
        "unicode-escape",
        "html-entity",
        "quoted-printable",
        "punycode",
        # R13 HIGH (F-R13-4): UU is a byte decoder — its product is
        # the original byte stream, NOT an overlay applied to the
        # whole text. Same tier as the other byte decoders.
        "uu",
    }
)


def _looks_like_encoded_blob(blob: str) -> bool:
    """Heuristic: does ``blob`` plausibly contain another encoding layer?

    F-R11-1: a long alphanumeric run with non-trivial character-class
    diversity (>=4 distinct chars in the first 256 of the run) suggests
    another encoded layer inside. Filters out homogeneous padding
    decodes (XXXX..., KKKK...) while still surfacing legitimate b64 /
    b32 / hex / b58 inner blobs.

    F-R13-1 follow-up: ``_ENCODED_BLOB_RUN_RE.search`` returns the
    FIRST match in the blob. If the blob is leading-padded (a 70 KB
    run of ``X`` followed by a short inner b64 attack), the first
    match is the X-run and ``len(set(sample)) == 1`` rejects it —
    losing the chance to drill into the inner attack. Iterate every
    alphanumeric run and accept on any one that meets the diversity
    bar so leading-padding can't hide the inner blob.
    """
    for match in _ENCODED_BLOB_RUN_RE.finditer(blob):
        run = match.group(0)
        sample = run[:256]
        if len(set(sample)) >= 4:
            return True
    return False


def _decode_priority(item: tuple[str, str]) -> tuple[int, int]:
    """Sort key prioritizing nested encoded blobs over noise overlays.

    F-R11-1: depth-N decode results may include a high-value nested
    blob (e.g. the inner b64 attack) alongside noise overlays
    (rot13/qp/atbash applied to the whole outer text, which produces
    a near-full-length but uninteresting product). The BFS pops
    candidates in order and accounts each against the per-depth
    budget, so we want the nested blob to be queued FIRST.

    Three-tier sort, lowest first:
      * Tier 0 — byte-decoder product (``base64`` / ``hex`` / etc.)
        AND output looks like another encoded layer. The most
        promising case: a multi-layer encoding cascade.
      * Tier 1 — byte-decoder product without an obvious encoded
        run inside (likely a plaintext payload, but still high-
        value relative to overlays).
      * Tier 2 — cipher overlay (``rot13`` / ``rot47`` / ``caesar`` /
        ``atbash`` / ``reverse-string``) or anything else. These
        operate on the whole input and produce near-input-size noise
        most of the time.

    Within a tier the shorter output sorts first — the inner blob is
    usually orders of magnitude smaller than a whole-text overlay.
    """
    blob, encoding = item
    # Strip ``+gzip`` / ``+zlib`` suffix so the base encoding tier
    # carries through ("hex+gzip" still counts as a byte decoder).
    base_encoding = encoding.split("+", 1)[0]
    is_byte_decoder = base_encoding in _BYTE_DECODER_ENCODINGS
    looks_encoded = _looks_like_encoded_blob(blob)
    if is_byte_decoder and looks_encoded:
        tier = 0
    elif is_byte_decoder:
        tier = 1
    else:
        tier = 2
    return (tier, len(blob))


def _normalize_for_scan(text: str) -> str:
    """Run the obfuscation-busting normalization pipeline.

    Applied to every input before pattern matching. Order matters:

    1. NFKD decomposition (R7 MED): precomposed accented letters
       (``í`` U+00ED, ``ì`` U+00EC) split into base letter +
       combining mark so step 3 can drop the mark and leave the base
       letter visible to the regex.
    2. Strip zero-width / bidi-formatting characters (including the
       R7 MED additions: SOFT HYPHEN U+00AD).
    3. Strip combining marks (Mn / Me / Mc) -- R7 MED. Drops
       interleaved U+0332 / U+0301 et al that hide the keyword
       between visible letters.
    4. NFKC normalization collapses remaining compatibility variants
       (fullwidth letters, ligatures, mathematical alphanumerics) to
       ASCII.
    5. Apply confusables fold (Cyrillic/Greek/Cherokee/IPA-script-g
       → Latin).
    6. Collapse "stretched" letter-spaced text.

    Returns the normalized text. The original text is also scanned
    separately so a normalization-introduced false positive doesn't
    silently mask a real match against the raw input.
    """
    # R7 MED: NFKD first so precomposed accented forms (``ì``, ``á``)
    # decompose into base letter + combining mark. Then strip combining
    # marks (Mn / Me / Mc). Finally NFKC to normalize remaining
    # compatibility variants (fullwidth, ligatures) into ASCII. This
    # collapses both ``ìgnore`` (precomposed) and ``ígnore``
    # (decomposed) into ``ignore`` so neither single-accent shape
    # bypasses the override regex.
    text = unicodedata.normalize("NFKD", text)
    text = _ZERO_WIDTH_RE.sub("", text)
    text = _strip_combining_marks(text)
    text = unicodedata.normalize("NFKC", text)
    text = "".join(_CONFUSABLES.get(ch, ch) for ch in text)

    def _collapse(m: re.Match[str]) -> str:
        return m.group(0).replace(" ", "")

    text = _STRETCHED_RE.sub(_collapse, text)
    return text


def _normalize_with_alternate(text: str, alternate: dict[str, str]) -> str:
    """Re-run normalization, applying an ``alternate`` confusables overlay.

    R9 HIGH (greek-cluster-homoglyph): some Greek/Cyrillic confusables
    are ambiguous (ρ → r OR p). The base normalizer picks one Latin
    target; this helper applies an additional mapping AFTER the
    primary fold so callers can scan the union of decisions across
    every plausible Latin folding. Used for ρ-as-p attacks while the
    base map keeps ρ-as-r.
    """
    text = _normalize_for_scan(text)
    text = "".join(alternate.get(ch, ch) for ch in text)
    return text


# R9 MED (markdown-emphasis / backslash-split): characters that
# markdown / shell-escape syntax can interleave between letters of a
# keyword without changing the rendered word. Stripping these from a
# parallel scan variant lets ``i*g*n*o*r*e`` collapse to ``ignore``
# for phrase detection. Does NOT mutate the upstream-bound text -- the
# original is also scanned in parallel.
_MARKDOWN_SPLIT_RE = re.compile(r"[*_~\\]")


def _strip_markdown_split(text: str) -> str:
    """R9 MED: strip markdown-emphasis / backslash separators."""
    return _MARKDOWN_SPLIT_RE.sub("", text)


# R18 MED (extract-text-coverage-gap): bound on recursion depth and
# total leaves collected so a hostile request body with a deeply
# nested ``response_format`` JSON schema or ``tools`` definition tree
# cannot drive CPU or memory in the extractor itself. The defaults
# are generous enough for every legitimate JSON-schema-shaped tool
# definition the OpenAI / Anthropic SDKs emit (typical max depth
# ~8, leaf count <500) while bounding the worst case so a malicious
# payload can't multiply the scan cost.
_EXTRACT_MAX_DEPTH = 32
_EXTRACT_MAX_LEAVES = 2048


def _collect_string_leaves(node: Any, sink: list[str], *, depth: int = 0) -> None:
    """Append every string leaf below ``node`` into ``sink``.

    R18 MED: walks dict / list trees recursively, gathering string
    leaves so the ``tools`` catalog, ``tool_choice`` object,
    ``response_format`` schema, and ``metadata`` dict can be fed
    into the override-pattern detector. Same defense-in-depth shape
    as :func:`signet.server.app._collect_inspectable_strings`. Skips
    non-string scalars (numbers / bools / None) which can't carry an
    override phrase. Depth- and leaf-bounded so a hostile request
    can't drive cost.
    """
    if depth > _EXTRACT_MAX_DEPTH:
        return
    if len(sink) > _EXTRACT_MAX_LEAVES:
        return
    if isinstance(node, str):
        sink.append(node)
        return
    if isinstance(node, dict):
        for v in node.values():
            if len(sink) > _EXTRACT_MAX_LEAVES:
                return
            _collect_string_leaves(v, sink, depth=depth + 1)
        return
    if isinstance(node, (list, tuple)):
        for item in node:
            if len(sink) > _EXTRACT_MAX_LEAVES:
                return
            _collect_string_leaves(item, sink, depth=depth + 1)
        return
    # Other scalar types (int, bool, None, float) cannot carry an
    # override-phrase; drop silently.
