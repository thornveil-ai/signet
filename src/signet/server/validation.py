"""Request/response structural validation, header safety, and JSON depth guards."""

from __future__ import annotations

import re
from contextlib import suppress
from typing import Any

from signet import __version__
from signet.core.audit import Decision


class _BodyTooLarge(Exception):
    """Raised when the inbound request body exceeds the configured cap.

    ``limit`` is the configured ``max_request_body_bytes`` cap;
    ``bytes_seen`` is how many bytes the reader accumulated before
    tripping the cap. Round 9 closure surfaces ``bytes_seen`` into
    the 413 audit row so operators can see whether a request was
    only just over the cap or massively over.
    """

    def __init__(self, limit: int, bytes_seen: int = 0) -> None:
        super().__init__(f"request body exceeds {limit} bytes")
        self.limit = limit
        self.bytes_seen = bytes_seen


def _result_to_decision(result: Any) -> Decision:
    """Map a CheckResult-or-None to the corresponding Decision."""
    if result is None or result.is_allow:
        return Decision.ALLOW
    if result.is_block:
        return Decision.BLOCK
    if result.is_redact:
        return Decision.REDACT
    if result.is_escalate:
        return Decision.ESCALATE
    return Decision.BLOCK  # fail closed if a future Decision is added without a mapping


#: Recursion ceiling for :func:`_contains_non_finite_float`. JSON
#: documents that legitimately exceed this depth are exceptionally
#: rare; deeper inputs are treated as suspicious and refused (returning
#: ``True``) so we never recurse without bound on adversarial payloads.
#: ``json.loads`` itself defends against pathological depth via its own
#: recursion limit, so reaching this is effectively a no-op safety net.
_NON_FINITE_WALK_MAX_DEPTH: int = 256

#: Hard ceiling on JSON object/array nesting depth in inbound request
#: bodies. ``json.loads`` is recursive in CPython, so a sufficiently
#: nested payload trips Python's interpreter ``RecursionError`` (raised
#: as a bare ``RecursionError``, NOT a ``json.JSONDecodeError``) and the
#: error message ("invalid JSON body") gives operators no signal as to
#: the actual cause. A 64-level cap covers legitimate chat-completion
#: bodies (deeply-nested tool call args are still under ~10 levels in
#: practice) and refuses pathological depths up front with a structured
#: ``json_too_deeply_nested`` 400 instead of an opaque parser failure.
_MAX_JSON_DEPTH: int = 64

#: Hard ceiling on ``X-Signet-Session`` header value length, in bytes.
#: Round 7 closure for the ``unbounded-session-id-length`` finding: the
#: ``InMemorySessionStore`` LRU caps the number of sessions at 10 000,
#: but did not cap the *length* of each session ID -- a pathological
#: caller could exhaust ~10 GB by registering 10 000 distinct 1-MB
#: IDs. UUIDs (~36 bytes), hex hashes (32-64 bytes), and any reasonable
#: opaque token fit comfortably under 256.
_MAX_SESSION_ID_BYTES: int = 256

#: Allowed characters in ``X-Signet-Session``. Round 7 closure for the
#: ``null-bytes-in-session-id-accepted`` finding: ``get_header_ci``
#: stripped whitespace but not control characters, so a session ID
#: like ``"\x00abc"`` or ``"line1\nline2"`` was stored verbatim and
#: surfaced as embedded NULs / newlines in operator log tails. The
#: charset below covers UUIDs, hex hashes, base64url, opaque tokens,
#: and most reasonable session-ID shapes; anything else is rejected
#: with a preflight audit row.
_SESSION_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_.:\-]+$")


def _header_value_is_safe(value: str) -> bool:
    """Return True when ``value`` is safe to forward as an HTTP header.

    Round 13 ``forwarded-header-crlf-injection`` closure: pre-fix the
    upstream-headers builder copied ``Authorization`` / ``OpenAI-Beta``
    / ``OpenAI-Organization`` straight from the inbound request without
    inspecting the values. h11 at the wire-send layer caught ``\\r\\n``
    sequences and raised ``LocalProtocolError``, which signet then
    funneled into a 502 ``upstream_protocol_violation`` -- the upstream
    got blamed for a client-side protocol violation, and dashboards
    alerting on upstream-failure-rate fired on a hostile client.

    Reject ``\\r``, ``\\n``, ``\\0``, and any other non-printable byte
    below 0x20 (except tab, 0x09) so the gate refuses the request with
    a structured 400 before the bytes ever touch the upstream HTTP
    client. Tab is allowed to permit folded header values; everything
    else in the C0 control range is wire-protocol-illegal in HTTP/1.1
    header values per RFC 7230 §3.2.6.

    Round 15 ``forwarded-header-non-ascii-mis-attributes-as-502``
    closure: extend the check to reject any byte in the ``0x80``-
    ``0xFF`` range. RFC 7230 §3.2.6 treats those as opaque ``obs-text``,
    but httpx (and most OpenAI-compatible upstreams) ASCII-encodes
    request header values at send time. Pre-fix a single ``0x85`` /
    ``0xA0`` / ``0xFF`` byte in ``Authorization`` survived the admit
    guard then raised ``UnicodeEncodeError`` deep inside the httpx
    client; signet's outer ``_outer_fallback_response`` catch then
    labelled the failure ``upstream_exception`` and returned a 502 with
    ``X-Signet-Upstream-Status`` attribution — the exact 502 mis-
    attribution shape R13 was built to retire. Refusing at admit time
    with ``header_invalid_charset`` + 400 + audit row keeps the
    failure mode attributed to the client.
    """
    for ch in value:
        cp = ord(ch)
        if cp == 0x09:  # tab is allowed
            continue
        if cp < 0x20 or cp >= 0x7F:
            # 0x7F (DEL) and the entire 0x80-0xFF obs-text range are
            # rejected. The strict ASCII-printable contract matches
            # what httpx will actually let through; admitting bytes
            # the downstream encoder cannot handle is the R15 mis-
            # attribution surface.
            return False
    return True


#: Set of registered ``/v1/*`` paths -- used by the 405 handler to
#: decide whether a method-mismatch request is on a real endpoint (in
#: which case 405 is correct) or on an unregistered path (in which case
#: 404 "endpoint not implemented" matches what POST to the same path
#: would return). Round 7 closure for the
#: ``get-on-v1-anything-returns-misleading-405`` finding.
_REGISTERED_V1_PATHS: frozenset[str] = frozenset(
    {
        "/v1/chat/completions",
        "/v1/completions",
        "/v1/embeddings",
        "/v1/realtime",
    }
)


def _unsupported_v1_body(path: str) -> dict[str, Any]:
    """Build the ``unsupported_v1`` 404 body for ``path``.

    Pulled out as a module-level helper so the 405-fallback path and
    the catch-all POST route share the exact same shape. Mismatched
    bodies between those two paths is the root cause of the M8
    ergonomics class and Round 7's
    ``get-on-v1-anything-returns-misleading-405`` finding.
    """
    return {
        "error": f"endpoint not implemented in signet v{__version__}",
        "endpoint": path if path.startswith("/v1/") else f"/v1/{path.lstrip('/')}",
        "note": (
            f"signet v{__version__} gates /v1/chat/completions, "
            "/v1/completions, and /v1/embeddings. /v1/audio/* "
            "and /v1/images/* are roadmapped -- their non-JSON "
            "request shapes need their own check protocols "
            "and aren't a copy-paste addition."
        ),
    }


#: Hard ceiling on a single SSE chunk decoded into a Python string.
#: Round 7 closure for the ``sse-stream-chunk-no-size-bound`` finding:
#: ``ResponseContext.extend_text`` caps the accumulated text at 1 MiB
#: but the per-chunk ``chunk_text`` and the working buffers inside
#: ``_SSEBuffer`` were unbounded, so a hostile upstream could OOM the
#: proxy with a single 100-MB chunk. 1 MiB matches the accumulated
#: text cap and is comfortably above legitimate chunk sizes (most
#: upstreams ship ~16 KiB chunks).
_MAX_STREAM_CHUNK_BYTES: int = 1 * 1024 * 1024

#: Hard ceiling on the unterminated-event raw-byte buffer held by
#: ``_forward_stream`` while waiting for an SSE event terminator.
#: Round 9 closure for the ``sse-pending-raw-unbounded`` finding: an
#: upstream that never emits a ``\n\n`` (or ``\r\n\r\n`` / ``\r\r``)
#: terminator could grow this buffer indefinitely -- 500 x 500 KB
#: unterminated chunks observed at ~250 MB / 720 MB peak. 4 MiB is
#: well above any legitimate single SSE event (which are typically
#: under a kilobyte each) and aborts hostile / broken upstreams with
#: a structured ``upstream_sse_unterminated`` audit row instead of
#: silently OOMing the host.
_MAX_PENDING_RAW_SSE_BYTES: int = 4 * 1024 * 1024

#: WHATWG EventSource spec line-terminator regex. Per the spec a line
#: terminator is one of ``\r\n``, ``\r``, or ``\n``; an SSE event is
#: dispatched on **two** consecutive line terminators. Round 9 closure
#: for the ``sse-cr-line-terminator-bypass`` finding: the previous
#: outer-loop only recognized ``\n\n`` and ``\r\n\r\n`` — spec-valid
#: ``\r\r``, ``\n\r``, ``\r\n\r``, ``\r\r\n``, ``\r\n\n``, and
#: ``\n\r\n`` terminator pairs were missed, so events using those
#: combinations were held in ``_pending_raw_sse`` (then yielded raw
#: at end-of-stream) while ``_SSEBuffer.feed``'s return value was
#: discarded. The regex matches any spec-valid two-terminator
#: sequence so the outer loop now agrees with the buffer's internal
#: ``splitlines()``-driven line dispatch. Anchored so we find the
#: LAST terminator in the buffer (greedy ``.search()`` over the
#: accumulated bytes).
_SSE_EVENT_TERMINATOR_RE: re.Pattern[bytes] = re.compile(rb"(?:\r\n|\r|\n)(?:\r\n|\r|\n)")

#: Round 9 default-deny: structural keys at the TOP LEVEL of ``delta``
#: that ``_collect_inspectable_strings`` skips when, AND ONLY WHEN, the
#: top-level delta value conforms to its expected wire contract (see
#: :func:`_validate_top_level_structural_field`). Anything else — known
#: text-bearing fields like ``content`` / ``refusal`` / ``reasoning``,
#: AND any new field a future upstream adds (``thinking``,
#: ``audio.text``, ``private_reasoning``) — is inspected by default.
#: Closes the ``sse-delta-fields-default-allow`` bypass class so new
#: upstream features ship at signet's safe-by-default position rather
#: than waiting on an allowlist update.
#:
#: Round 11 ``sse-delta-structural-keys-denylist-content-bypass``
#: closure: the skip is now scoped to the TOP-LEVEL delta object only
#: AND gated on a structural-contract validator. Nested dicts/lists are
#: always inspected (a key named ``finish_reason`` or ``type`` inside
#: e.g. ``delta.tool_calls[0]`` is no longer a smuggle channel), AND a
#: top-level structural value that doesn't conform (e.g. ``delta.role``
#: with a non-enumerated string, or ``delta.type`` carrying a nested
#: dict) is reported as a protocol violation so the stream aborts
#: instead of skipping inspection.
_SSE_DELTA_STRUCTURAL_KEYS: frozenset[str] = frozenset(
    {
        # OpenAI delta structural fields — role label, index pointer,
        # message-id / type discriminator. Never text-bearing.
        "role",
        "index",
        "id",
        "type",
        # tool-call structural ids (NOT function.name or
        # function.arguments which are inspected by the recursive
        # walk in the same helper).
        "function_call_id",
        "tool_call_id",
        # Anthropic-shim / vendor structural fields that some
        # OpenAI-compatible proxies pass through verbatim. ``stop``
        # is a finish-reason token; ``object`` is the wire-shape
        # discriminator (``chat.completion.chunk``).
        "stop",
        "object",
        # ``finish_reason`` lives at the choice level rather than the
        # delta level but appears in nested dicts from some shims.
        "finish_reason",
    }
)


#: Enumerated values for ``delta.role`` per the OpenAI chat-completions
#: streaming spec. Any other value at the top level is treated as a
#: protocol violation so the stream aborts rather than letting a
#: hostile upstream smuggle classified text through ``delta.role``.
#:
#: Intent: this enum covers the OpenAI chat-completions wire shape
#: AND Anthropic-shim flows where an OpenAI-compatible proxy (LiteLLM,
#: Bedrock OpenAI-compat, etc.) forwards Anthropic role labels verbatim.
#: ``developer`` was added in OpenAI's December 2024 o1/o3 rollout --
#: Round 13 ``sse-delta-role-developer-aborts`` closure adds it so a
#: legitimate stream from those model families is not misclassified as
#: a protocol violation and aborted via ``upstream_sse_malformed``.
#: Anthropic raw streams flow through signet via shims that translate
#: to OpenAI shape before signet sees them; ``human`` (Anthropic) is
#: intentionally absent here -- a raw Anthropic stream would not parse
#: at the choices/delta layer at all, so adding ``human`` would only
#: bless a shape signet would otherwise refuse anyway.
_SSE_DELTA_ROLE_VALUES: frozenset[str] = frozenset(
    {"system", "user", "assistant", "tool", "function", "developer"}
)


#: Enumerated values for ``delta.finish_reason``. ``None`` (absent or
#: explicit JSON null) is also valid -- it appears as ``None`` in the
#: parsed dict and is handled separately in the validator.
#:
#: Intent: this enum covers BOTH the OpenAI chat-completions finish-
#: reason set (``stop``, ``length``, ``tool_calls``, ``content_filter``,
#: ``function_call``) AND the Anthropic-shim set (``end_turn``,
#: ``max_tokens``, ``stop_sequence``). Some OpenAI-compatible shims
#: (LiteLLM, AWS Bedrock OpenAI-compat) forward the Anthropic finish-
#: reason values verbatim rather than translating them. Round 13
#: ``sse-delta-finish-reason-anthropic-aborts`` closure adds those so
#: a legitimate OpenAI-shaped stream from an Anthropic upstream via a
#: leaky shim is not falsely aborted via ``upstream_sse_malformed``.
#: Round 15 ``sse-event-level-fields-bypass-inspection`` closure
#: (F-R15-2). Structural keys at the TOP LEVEL of an SSE event object
#: (one level up from ``delta``) whose values match an enumerated wire
#: contract and may therefore be skipped during inspection. Anything
#: else -- including string-valued event fields whose values are
#: attacker- or vendor-influenced (``id``, ``model``,
#: ``system_fingerprint``, ``error.message``, non-standard top-level
#: fields) -- is inspected by the recursive walker.
#:
#: The set is deliberately tight: only enum-shaped fields with closed
#: value sets are skipped. ``id`` and ``model`` and
#: ``system_fingerprint`` are string-valued but the upstream gets to
#: pick the value, so they're inspected like content. ``created`` and
#: ``usage.*`` are int-valued and skip via the walker's type filter
#: (the walker only collects strings / bytes), so they don't need
#: explicit entries here.
_SSE_EVENT_STRUCTURAL_KEYS: frozenset[str] = frozenset(
    {
        # Wire-shape discriminator: ``chat.completion.chunk``,
        # ``chat.completion``, ``text_completion``,
        # ``text_completion.chunk``. Any other value is a protocol
        # violation -- abort the stream rather than skip.
        "object",
    }
)


#: Enumerated values for ``event.object`` -- the OpenAI / OpenAI-compat
#: wire-shape discriminator at the top level of an SSE chunk. Round 15
#: ``sse-event-level-fields-bypass-inspection`` closure: an event whose
#: ``object`` is none of these is treated as a protocol violation and
#: the stream aborts via ``upstream_sse_malformed``. ``embedding`` and
#: ``list`` are unary-shape values (would not appear in a streaming
#: chunk) but are included for forward compatibility with shims that
#: pre-buffer non-streaming responses into a single SSE event.
_SSE_EVENT_OBJECT_VALUES: frozenset[str] = frozenset(
    {
        "chat.completion.chunk",
        "chat.completion",
        "text_completion",
        "text_completion.chunk",
        # Embeddings/list shapes for shims that emit them via SSE.
        "embedding",
        "list",
    }
)


#: Round 17 ``choices[i]-sibling-fields-uninspected`` closure (F-R17-1):
#: structural keys at the CHOICE level (one level below the event, one
#: level above ``delta``) that ``_collect_inspectable_strings`` may skip
#: when, AND ONLY WHEN, the choice-level value conforms to its
#: enumerated wire contract (see :func:`_validate_choice_structural_field`).
#: Anything else under a choice -- ``text`` (legacy ``/v1/completions``
#: streaming), ``message`` (chat.completion buffered-as-SSE), ``logprobs``
#: (token-level logprob payloads whose ``content[i].token`` and
#: ``top_logprobs[j].token`` are attacker-influenced strings), ``delta``
#: itself (handled separately by the delta-level walker), and any
#: future text-bearing field -- is inspected by the recursive walker.
#:
#: F-R15-2 stripped ``choices`` from the event-top walk to avoid double-
#: walking ``delta`` strings, but the matching choice-level loop in
#: ``_flush_event`` only re-included ``delta``. Sibling fields of
#: ``delta`` inside a choice (``text``, ``message``, ``logprobs``, the
#: choice-level ``finish_reason``) skipped inspection entirely. Closes
#: the same class of walker-scope bypass that F-R15-2 closed at the
#: event-top layer, one level deeper into the event tree.
_SSE_CHOICE_STRUCTURAL_KEYS: frozenset[str] = frozenset(
    {
        # Choice-level enum-shaped finish_reason (OpenAI ships it at
        # the choice level rather than under ``delta``).
        "finish_reason",
        # Per-choice index pointer -- int, never text-bearing.
        "index",
        # Some shims pre-buffer non-streaming responses into a single
        # SSE choice that carries its own ``object`` discriminator.
        "object",
    }
)


def _validate_choice_structural_field(key: str, value: Any) -> str:
    """Return an outcome token for a choice-level ``choice.<key>`` value.

    Round 17 ``choices[i]-sibling-fields-uninspected`` closure (F-R17-1):
    sibling of :func:`_validate_top_level_structural_field` (delta-level)
    and :func:`_validate_event_top_level_structural_field` (event-level)
    scoped to the choice-level structural set. The choice-level
    ``finish_reason`` shares the delta-level finish-reason enum
    (OpenAI / Anthropic-via-shim values) so a hostile upstream cannot
    bypass the enum check by relocating the marker from
    ``delta.finish_reason`` to ``choices[i].finish_reason`` (a
    documented asymmetry called out in F-R17-4 and subsumed by this
    fix). ``index`` is a non-negative int; a non-int / bool value
    is treated as a protocol violation. ``object`` shares the event-
    level object enum.
    """
    if key == "finish_reason":
        if value is None:
            return _STRUCTURAL_OK
        if not isinstance(value, str):
            return _STRUCTURAL_WALK
        if value in _SSE_DELTA_FINISH_REASON_VALUES:
            return _STRUCTURAL_OK
        return _STRUCTURAL_ABORT
    if key == "index":
        if isinstance(value, bool):
            return _STRUCTURAL_ABORT
        if isinstance(value, int):
            return _STRUCTURAL_OK
        if value is None:
            return _STRUCTURAL_OK
        return _STRUCTURAL_WALK
    if key == "object":
        if value is None:
            return _STRUCTURAL_OK
        if not isinstance(value, str):
            return _STRUCTURAL_WALK
        if value in _SSE_EVENT_OBJECT_VALUES:
            return _STRUCTURAL_OK
        return _STRUCTURAL_ABORT
    # Defense in depth: an unknown key shouldn't be in
    # _SSE_CHOICE_STRUCTURAL_KEYS in the first place; fall through to
    # WALK rather than silently skip if a future entry lands without
    # a matching branch.
    return _STRUCTURAL_WALK


def _validate_event_top_level_structural_field(key: str, value: Any) -> str:
    """Return an outcome token for an event-level ``event.<key>`` value.

    Round 15 sibling of :func:`_validate_top_level_structural_field`
    but scoped to event-level structural fields (one level up from the
    delta-level structural set). Currently the only event-level
    enum-shaped field is ``object``; ``id``, ``model``, and
    ``system_fingerprint`` are intentionally NOT structural here --
    they are open strings whose values reflect attacker- or vendor-
    influenced state, so they are inspected like content by the
    recursive walker.
    """
    if key == "object":
        if value is None:
            return _STRUCTURAL_OK
        if not isinstance(value, str):
            return _STRUCTURAL_WALK
        if value in _SSE_EVENT_OBJECT_VALUES:
            return _STRUCTURAL_OK
        return _STRUCTURAL_ABORT
    # Defense-in-depth: an unknown key shouldn't be in
    # _SSE_EVENT_STRUCTURAL_KEYS in the first place, but if a future
    # entry lands without a matching branch, fall through to WALK
    # rather than silently skip.
    return _STRUCTURAL_WALK


_SSE_DELTA_FINISH_REASON_VALUES: frozenset[str] = frozenset(
    {
        # OpenAI chat-completions
        "stop",
        "length",
        "tool_calls",
        "content_filter",
        "function_call",
        # Anthropic-shim values forwarded verbatim by leaky proxies.
        # ``end_turn``, ``max_tokens``, ``stop_sequence`` are the
        # canonical Anthropic finish-reason set; ``pause_turn`` and
        # ``tool_use`` were added in Anthropic's late-2025 streaming
        # protocol (``tool_use`` overlaps semantically with OpenAI's
        # ``tool_calls`` -- some shims pick one and some pass both
        # through verbatim). Round 15 ``finish-reason-anthropic-2025-
        # additions`` closure: include both so a legitimate Anthropic-
        # via-shim stream does not abort with ``upstream_sse_malformed``.
        "end_turn",
        "max_tokens",
        "stop_sequence",
        "pause_turn",
        "tool_use",
    }
)


class _DepthSentinelList(list[str]):
    """List subclass used by :func:`_collect_inspectable_strings` to
    signal that the recursion-depth cap was tripped.

    Round 11 ``sse-delta-recursive-walk-depth-bypass`` closure: pre-fix
    the walker silently returned ``[]`` when ``depth > _max_depth`` so a
    7+-level nested ``delta`` payload bypassed inspection while the raw
    bytes still reached the client. The walker now returns this typed
    sentinel so the caller in :meth:`_SSEBuffer._flush_event` can flag
    ``malformed_event_seen`` and abort the stream via
    ``upstream_delta_too_deep`` instead of fail-open truncating.

    Carrying the signal as a typed subclass (rather than a side-channel
    attribute) keeps the walker's return-type checkable without an
    out-of-band exception path or a tuple return, and propagates
    cleanly through nested ``extend`` calls when the caller wraps a
    deep return in another result.
    """


# Outcome tokens for :func:`_validate_top_level_structural_field`:
# ``"ok"``     — value conforms; the walker may skip the field.
# ``"abort"``  — value is the right TYPE but a wrong VALUE for a closed-
#                set contract (e.g. ``delta.role`` is a string but not
#                in :data:`_SSE_DELTA_ROLE_VALUES`). Treated as a
#                protocol violation; the stream aborts via
#                ``upstream_sse_malformed``.
# ``"walk"``   — value is the wrong TYPE entirely (a nested dict / list
#                in place of a structural string). Don't skip and don't
#                abort: walk the value's strings through inspection so
#                any classification marker hidden inside the misshapen
#                value is caught by the inspection pipeline.
_STRUCTURAL_OK = "ok"
_STRUCTURAL_ABORT = "abort"
_STRUCTURAL_WALK = "walk"


def _validate_top_level_structural_field(key: str, value: Any) -> str:
    """Return an outcome token for a top-level ``delta.<key>`` value.

    Round 11 ``sse-delta-structural-keys-denylist-content-bypass``
    closure: the pre-fix skip was a fail-open content channel. Hostile
    upstreams set ``delta.role`` to an arbitrary string carrying a
    classification marker and the inspector skipped it entirely. The
    skip is now gated on a per-field contract:

    * ``role`` must be one of :data:`_SSE_DELTA_ROLE_VALUES`.
    * ``finish_reason`` must be ``None`` or one of
      :data:`_SSE_DELTA_FINISH_REASON_VALUES`.
    * ``index``, ``id``, ``type``, ``function_call_id``,
      ``tool_call_id``, ``stop``, ``object`` must be a non-empty
      string (or int for ``index``) with no control bytes
      (< 0x20 or 0x7f), or ``None``.

    Returns:
        ``_STRUCTURAL_OK`` if the value conforms; the walker skips
        the field.
        ``_STRUCTURAL_ABORT`` if the value is the right TYPE but a
        wrong VALUE for a closed-set contract (a hostile upstream
        with ``delta.role="(S//NF)"`` lands here); the stream
        aborts via the malformed-event path.
        ``_STRUCTURAL_WALK`` if the value is the wrong TYPE entirely
        (a nested dict / list); don't skip and don't abort -- walk
        the value's strings so any embedded marker is caught by the
        inspection pipeline (the test case
        ``delta.type={"nested":"(S//NF)"}`` lands here).
    """
    if key == "role":
        if not isinstance(value, str):
            return _STRUCTURAL_WALK
        if value in _SSE_DELTA_ROLE_VALUES:
            return _STRUCTURAL_OK
        return _STRUCTURAL_ABORT
    if key == "finish_reason":
        if value is None:
            return _STRUCTURAL_OK
        if not isinstance(value, str):
            return _STRUCTURAL_WALK
        if value in _SSE_DELTA_FINISH_REASON_VALUES:
            return _STRUCTURAL_OK
        return _STRUCTURAL_ABORT
    if key == "index":
        # OpenAI ships index as an int; some shims ship it as a string.
        # Both are acceptable as long as a string carries no control bytes.
        if isinstance(value, bool):
            return _STRUCTURAL_ABORT
        if isinstance(value, int):
            return _STRUCTURAL_OK
        if value is None:
            return _STRUCTURAL_OK
        if isinstance(value, str):
            if value and all(0x20 <= ord(c) < 0x7F for c in value):
                return _STRUCTURAL_OK
            return _STRUCTURAL_ABORT
        return _STRUCTURAL_WALK
    # id, type, function_call_id, tool_call_id, stop, object: non-empty
    # string with no control bytes, OR None. A nested dict/list value
    # is the wrong type entirely -- fall into walk so embedded markers
    # get inspected. A control-byte-laced string IS the right type but
    # fails the contract -- abort.
    if value is None:
        return _STRUCTURAL_OK
    if isinstance(value, str):
        if value and all(0x20 <= ord(c) < 0x7F for c in value):
            return _STRUCTURAL_OK
        return _STRUCTURAL_ABORT
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        # ``stop`` is sometimes a numeric token-ID in legacy shims;
        # accept any non-bool number.
        return _STRUCTURAL_OK
    return _STRUCTURAL_WALK


def _collect_inspectable_strings(
    obj: Any,
    *,
    depth: int = 0,
    _max_depth: int | None = None,
    _top_level: bool = False,
    _event_top_level: bool = False,
    _choice_top_level: bool = False,
) -> list[str]:
    """Walk a nested JSON-shaped object, returning all inspectable strings.

    Round 9 ``sse-delta-fields-default-allow`` and
    ``sse-tool-call-function-description-uninspected`` closure: the
    pre-fix ``_flush_event`` allowlisted a fixed set of delta string
    fields (``content``, ``refusal``, ``reasoning``,
    ``reasoning_content``, ``audio.transcript``) and tool-call sub-
    fields (``function.name``, ``function.arguments``); every other
    string-valued field was silently bypassed (``delta.thinking``,
    ``delta.audio.text``, ``delta.private_reasoning``,
    ``tool_calls[*].function.description``, etc.). New OpenAI-
    compatible features ship faster than that allowlist updates.

    Post-fix: walk the dict / list recursively. Every string value
    not under a key in :data:`_SSE_DELTA_STRUCTURAL_KEYS` (at the top
    level only, per the Round 11 fix) is inspected. This converts the
    allowlist into a denylist of top-level structural fields, so new
    text-bearing fields ship safe-by-default.

    Round 11 ``sse-delta-recursive-walk-depth-bypass`` closure: the
    pre-fix ``_max_depth=6`` cap silently returned ``[]`` for content
    at depth 7+, while the raw SSE bytes carrying the deep-nested
    payload were already buffered and would be yielded to the client.
    The cap is raised to match :data:`_MAX_JSON_DEPTH` (so attackers
    can't exploit a smaller walker cap than the parser allows), and
    hitting the cap returns a result list with the ``_depth_exceeded``
    attribute set so the caller aborts the stream instead of fail-open
    truncating.

    Round 11 ``sse-delta-structural-keys-denylist-content-bypass``
    closure: structural-key skip is scoped to the TOP LEVEL only (the
    ``_top_level`` flag distinguishes the caller-provided delta from
    nested dicts) AND gated on
    :func:`_validate_top_level_structural_field` -- a misshapen
    structural value (e.g. ``delta.role = "(S//NF)"``) fails the
    contract, returns False from the validator, drops the skip, and
    inspects the string normally. Nested dicts are walked without any
    key-based skip: a key named ``finish_reason`` or ``type`` inside
    ``delta.tool_calls[0]`` is no longer a smuggle channel.

    Round 15 ``walker-ignores-bytes-bytearray-tuple`` closure
    (F-R15-9): JSON parses never produce ``bytes`` / ``bytearray`` /
    ``tuple`` types, but a subclass-override realtime live-bridge that
    constructs ``event`` dicts directly in Python from a non-JSON wire
    protocol (Cap'n Proto, MessagePack, a custom WS binary sub-
    protocol) could embed classified bytes in any of these value
    types and have them pass through inspection. ``bytes`` /
    ``bytearray`` values are utf-8 best-effort-decoded and the result
    (or a hex prefix for binary-only payloads) is appended for
    inspection; ``tuple`` values are walked as if they were ``list``.
    Tuples decoded from typed wire formats are the most common shape.
    """
    if _max_depth is None:
        _max_depth = _MAX_JSON_DEPTH
    if depth > _max_depth:
        # Return the typed sentinel so callers (``_flush_event``)
        # convert into ``malformed_event_seen=True`` and abort the
        # stream via ``upstream_delta_too_deep`` instead of silently
        # truncating inspection.
        return _DepthSentinelList()
    out: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            # Round 17 ``choices[i]-sibling-fields-uninspected`` (F-R17-1)
            # closure: when this walker is invoked on a choice dict with
            # ``_choice_top_level=True``, ``delta`` is intentionally
            # skipped here because the caller (``_flush_event``) walks it
            # separately with the delta-level structural contract. Other
            # siblings (``text``, ``message``, ``logprobs``, etc.) fall
            # through to the standard inspection / walk path below.
            if _choice_top_level and isinstance(key, str) and key == "delta":
                continue
            if _top_level and isinstance(key, str) and key in _SSE_DELTA_STRUCTURAL_KEYS:
                outcome = _validate_top_level_structural_field(key, value)
                if outcome == _STRUCTURAL_OK:
                    # Conformant structural value: skip the field. The
                    # value is a known structural token, not a text-
                    # bearing field, and the wire contract is upheld.
                    continue
                # _STRUCTURAL_ABORT and _STRUCTURAL_WALK both fall
                # through into the inspection / walk path below so the
                # value's strings reach the inspection pipeline. The
                # caller (``_flush_event``) additionally checks the
                # outcome and flags ``malformed_event_seen`` for
                # _STRUCTURAL_ABORT so the stream is aborted; we
                # intentionally inspect the strings too because the
                # _STRUCTURAL_WALK path is reached BEFORE the caller's
                # post-loop abort check and there is no harm in adding
                # the inspectable strings to ``out`` regardless.
            elif _event_top_level and isinstance(key, str) and key in _SSE_EVENT_STRUCTURAL_KEYS:
                # Round 15 ``sse-event-level-fields-bypass-inspection``
                # (F-R15-2) closure: event-level structural keys (e.g.
                # ``object``) get their own enum validator. Same
                # contract as delta-level: OK skips, ABORT/WALK fall
                # through. The caller (``_flush_event``) re-validates
                # the outcome separately so it can flag the malformed-
                # event abort path.
                outcome = _validate_event_top_level_structural_field(key, value)
                if outcome == _STRUCTURAL_OK:
                    continue
            elif _choice_top_level and isinstance(key, str) and key in _SSE_CHOICE_STRUCTURAL_KEYS:
                # Round 17 ``choices[i]-sibling-fields-uninspected``
                # (F-R17-1) closure: choice-level structural keys get
                # their own enum validator. Same contract as the delta-
                # and event-level paths above: OK skips, ABORT/WALK fall
                # through so the caller (``_flush_event``) can flag the
                # malformed-event abort path. Lifts the choice-level
                # ``finish_reason`` enum check that F-R17-4 documented
                # as missing.
                outcome = _validate_choice_structural_field(key, value)
                if outcome == _STRUCTURAL_OK:
                    continue
            if isinstance(value, str):
                out.append(value)
            elif isinstance(value, (bytes, bytearray)):
                # F-R15-9: best-effort utf-8 decode so bytes values
                # constructed by a live-bridge subclass from a typed
                # wire protocol still reach INSPECTION. Errors are
                # replaced rather than ignored so any partial-utf8
                # marker (e.g. a (S//NF) substring with one trailing
                # invalid byte) is still scannable. Defense in depth:
                # ``bytes()`` / decode shouldn't raise on bytes /
                # bytearray inputs, but a custom bytes-like subclass
                # with a hostile ``__bytes__`` could -- ``suppress``
                # drops the value rather than crashing the walker.
                with suppress(Exception):
                    out.append(bytes(value).decode("utf-8", errors="replace"))
            elif isinstance(value, (dict, list, tuple)):
                nested = _collect_inspectable_strings(value, depth=depth + 1, _max_depth=_max_depth)
                if isinstance(nested, _DepthSentinelList):
                    sentinel: list[str] = _DepthSentinelList()
                    sentinel.extend(out)
                    sentinel.extend(nested)
                    return sentinel
                out.extend(nested)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, (bytes, bytearray)):
                # F-R15-9: matching defense-in-depth path for list /
                # tuple items. See the dict branch above for rationale.
                with suppress(Exception):
                    out.append(bytes(item).decode("utf-8", errors="replace"))
            elif isinstance(item, (dict, list, tuple)):
                nested = _collect_inspectable_strings(item, depth=depth + 1, _max_depth=_max_depth)
                if isinstance(nested, _DepthSentinelList):
                    sentinel = _DepthSentinelList()
                    sentinel.extend(out)
                    sentinel.extend(nested)
                    return sentinel
                out.extend(nested)
    return out


def _exceeds_json_depth(raw: bytes, *, limit: int = _MAX_JSON_DEPTH) -> bool:
    """Return True if the raw JSON bytes exceed ``limit`` nesting depth.

    Counts unescaped ``{``/``[`` openers vs ``}``/``]`` closers,
    respecting JSON string literals (so brackets inside strings don't
    bump the depth counter) and JSON's standard string escape rule
    (``\\"`` inside strings does not close the string). This is a
    structural scanner, not a parser -- it deliberately does not
    validate other JSON syntax. Callers run :func:`json.loads` after
    this check passes.

    The scanner is bounded by ``len(raw)`` so it cannot recurse and
    cannot OOM; it walks the bytes exactly once.
    """
    depth = 0
    max_depth = 0
    in_string = False
    escape = False
    for byte in raw:
        if in_string:
            if escape:
                escape = False
                continue
            if byte == 0x5C:  # backslash
                escape = True
                continue
            if byte == 0x22:  # double quote
                in_string = False
            continue
        if byte == 0x22:  # double quote -- entering a string literal
            in_string = True
            continue
        if byte == 0x7B or byte == 0x5B:  # { or [
            depth += 1
            if depth > max_depth:
                max_depth = depth
                if max_depth > limit:
                    return True
        elif byte == 0x7D or byte == 0x5D:  # } or ]
            depth -= 1
    return max_depth > limit


def _contains_non_finite_float(obj: Any, _depth: int = 0) -> bool:
    """Recursively scan a JSON-decoded value for NaN / Infinity / -Infinity.

    Used by :meth:`SignetApp._admit` to refuse bodies that ``json.loads``
    happily parsed (Python permits the non-standard NaN/Infinity
    literals) but which httpx's strict JSON encoder would reject when
    forwarding to the upstream. Catching this here turns a confusing
    502 "upstream forward failed" into an honest 400 client error.

    Notes on safety:

    * ``json.loads`` produces tree-shaped structures (it never reuses a
      node), so we don't need an ``id(obj)`` visited-set for cycle
      detection on parsed bodies. The ``_depth`` ceiling is a belt-and-
      braces guard for callers who happen to feed in hand-built objects.
    * Booleans inherit from ``int``, not ``float``, so they don't trip
      the float branch. ``int`` values are always finite.
    """
    if _depth > _NON_FINITE_WALK_MAX_DEPTH:
        # Fail closed: deeper than we'll walk → treat as suspicious.
        return True
    if isinstance(obj, float):
        # ``math.isfinite`` is the canonical predicate; the literal
        # comparisons in the bug-report spec also work but are noisier.
        import math

        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_contains_non_finite_float(v, _depth + 1) for v in obj.values())
    if isinstance(obj, list):
        return any(_contains_non_finite_float(v, _depth + 1) for v in obj)
    return False


def _extract_redirect_host(location: str | None) -> str | None:
    """Extract just the host portion of a ``Location`` header value.

    Returns ``None`` when the location is missing, blank, or malformed.
    Deliberately drops the path, query, and fragment so the signet
    response never echoes raw redirect URLs back to the caller -- an
    attacker-controlled upstream could otherwise smuggle URL paths
    (PII, SSRF targets, etc.) into the response body through a 302
    redirect that signet trustfully reflected. The host alone is
    enough for operators to triage the misbehaving upstream.

    Both absolute (``https://evil.example.com/x``) and relative
    (``/login``) Location values are accepted: a relative redirect
    means the upstream is asking the client to go back to itself, so
    the host is unchanged. Returning ``None`` for that case lets the
    response body distinguish "redirect to <known host>" from
    "redirect to somewhere else entirely" without leaking the path.
    """
    if not location:
        return None
    location = location.strip()
    if not location:
        return None
    from urllib.parse import urlparse

    try:
        parsed = urlparse(location)
    except ValueError:
        return None
    host = parsed.netloc or None
    # Strip optional ``userinfo@`` prefix so a hostile Location of
    # ``http://user:pass@victim.example.com/...`` does not leak the
    # creds through ``X-Signet-Upstream``-style attribution.
    if host and "@" in host:
        host = host.rsplit("@", 1)[-1] or None
    return host


def _walk_path(data: Any, path: tuple[Any, ...]) -> Any:
    """Walk a (key, key, ...) path through nested dict/list, returning ``None``
    if any step is missing or the wrong type. Used by :meth:`_forward_unary`
    to extract the response text from upstreams of different shapes
    (chat → choices[0].message.content, completions → choices[0].text)."""
    cur = data
    for key in path:
        if isinstance(cur, dict):
            cur = cur.get(key)
        elif isinstance(cur, list) and isinstance(key, int) and 0 <= key < len(cur):
            cur = cur[key]
        else:
            return None
        if cur is None:
            return None
    return cur
