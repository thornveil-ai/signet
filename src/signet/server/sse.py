"""Stateful SSE re-assembler and delta content extraction."""

from __future__ import annotations

import json
from typing import Any

from signet.server.validation import (
    _MAX_JSON_DEPTH,
    _MAX_STREAM_CHUNK_BYTES,
    _SSE_CHOICE_STRUCTURAL_KEYS,
    _SSE_DELTA_STRUCTURAL_KEYS,
    _SSE_EVENT_STRUCTURAL_KEYS,
    _STRUCTURAL_ABORT,
    _collect_inspectable_strings,
    _DepthSentinelList,
    _validate_choice_structural_field,
    _validate_event_top_level_structural_field,
    _validate_top_level_structural_field,
)

#: SSE field-name prefixes that ``_SSEBuffer`` will scan when
#: ``inspect_all_sse_lines`` is enabled (S6). The bare ``:`` prefix is
#: the SSE comment shape; everything else is a per-spec field.
#: ``data:`` is always scanned regardless of the flag.
_SSE_NON_DATA_PREFIXES: tuple[str, ...] = ("event:", "id:", "retry:", ":")

#: Round 7 ``sse-non-content-fields-uninspected`` documented the
#: historical allowlist of OpenAI streaming delta fields that carry
#: inspectable text (``content``, ``refusal``, ``reasoning``,
#: ``reasoning_content``, ``audio.transcript``) plus
#: ``tool_calls[*].function.{name,arguments}``. Round 9
#: ``sse-delta-fields-default-allow`` superseded the allowlist with
#: the default-deny recursive walk in
#: :func:`_collect_inspectable_strings`, so this module no longer
#: carries the field list as a constant — the walk inspects every
#: string under ``delta.*`` unless its key is in
#: :data:`_SSE_DELTA_STRUCTURAL_KEYS`.


class _SSEBuffer:
    """Per-stream SSE re-assembler.

    Round 7 ``sse-chunk-boundary-bypass`` closure. Pre-fix
    ``_extract_sse_content`` was stateless across ``aiter_bytes()``
    chunks: a ``data:`` line split across raw byte chunks (TLS records,
    HTTP/2 frames, MTU-sized segments) left ``accumulated_text`` empty,
    so ``ScopeDriftCheck`` / ``RegexOutputCheck`` were blind while the
    raw bytes were still forwarded to the client.

    Post-fix: the buffer is allocated once per stream and fed every
    chunk in order. It holds any trailing partial line in
    ``_pending_line`` and any unfinished event's ``data:`` payloads in
    ``_pending_data`` until a real ``\\n``-or-``\\r\\n`` terminator
    arrives. Complete events are parsed exactly once and the resulting
    text is returned to the caller, who then calls
    ``ResponseContext.extend_text`` so INSPECTION sees the full content.

    Buffer caps:

    * ``_pending_line`` is bounded by ``_MAX_STREAM_CHUNK_BYTES`` so a
      hostile upstream cannot OOM the proxy by sending one infinite
      line with no terminator (otherwise the inner re-assembly would
      grow without bound).
    * ``_pending_data`` is similarly bounded; an event whose assembled
      payload exceeds the cap is dropped and counted as malformed.

    The buffer is inspection-only: the proxy still forwards
    ``raw_chunk`` verbatim to the client. The byte stream the client
    sees never differs from what the upstream sent (except when
    inspection decides to abort, in which case the offending chunk is
    never yielded).

    ``dropped_frame_count`` is incremented every time ``_flush_event``
    catches a ``JSONDecodeError`` or the per-buffer caps trip; the
    streaming forward path surfaces this in the ``pipeline.complete``
    audit metadata (Round 7
    ``sse-malformed-event-silently-dropped`` closure).
    """

    def __init__(self, *, inspect_all_lines: bool = False) -> None:
        self._pending_line: str = ""
        self._pending_data: list[str] = []
        self._pending_data_bytes: int = 0
        self._inspect_all_lines: bool = inspect_all_lines
        self.dropped_frame_count: int = 0
        # F3 (streaming COMMITMENT): tool calls arrive fragmented across
        # SSE events -- ``function.name`` lands in the first delta for a
        # given ``index``, ``function.arguments`` accumulates over many
        # subsequent ones. Reassemble per index so the forward path can
        # run COMMITMENT against a real tool name.
        #
        # ``pending_tool_calls`` is a drain-queue of indices whose name
        # has just become known. Gating on FIRST SIGHT of the name (not
        # at ``finish_reason == "tool_calls"``) is deliberate: the tier
        # decision only needs the name, and refusing early means the
        # arguments never stream to the client at all. Waiting for the
        # complete call would leak every argument byte before the abort.
        self.tool_calls: dict[int, dict[str, str]] = {}
        self.pending_tool_calls: list[int] = []
        # Round 9 ``sse-unparseable-json-event-leaks-raw-bytes``
        # closure: when an event's assembled ``data:`` payload fails
        # JSON parse, the raw bytes had already been buffered by the
        # outer ``_forward_stream`` loop, which would forward them
        # verbatim to the client (the joined ``data: ...\ndata:
        # garbage`` smuggle pattern). The forward path now polls this
        # flag after each ``feed()`` and aborts the stream via
        # ``upstream_sse_malformed`` instead of releasing the raw
        # buffered bytes.
        self.malformed_event_seen: bool = False
        # Round 11 ``sse-delta-recursive-walk-depth-bypass`` closure:
        # set to True when ``_collect_inspectable_strings`` returns the
        # depth-exceeded sentinel for an event's delta tree. The
        # forward path treats this as ``malformed_event_seen`` for the
        # abort path AND substitutes the dedicated
        # ``upstream_delta_too_deep`` abort-reason token so dashboards
        # can split walker-cap aborts from JSON-parse-failure aborts.
        self.delta_too_deep_seen: bool = False
        # Characters of MODEL OUTPUT assembled so far -- delta/message
        # content only.
        #
        # The text returned by ``feed()`` is the INSPECTION surface and
        # deliberately includes event metadata (``id``, ``model``, and
        # other non-structural strings), because a hostile upstream can
        # smuggle markers through those fields. But that metadata repeats
        # on EVERY chunk, so the inspection surface grows with chunk
        # count rather than with how much the model said: a chunk
        # carrying one character of content contributes 58 characters,
        # of which 57 are a repeated id and model name.
        #
        # Any output budget measured against the inspection surface is
        # therefore wrong by a factor of the chunk count. This counter is
        # what an output budget should read.
        self.output_char_count: int = 0

    def feed(self, chunk_text: str) -> str:
        """Glue the chunk to any prior partial line, emit completed events.

        Returns the concatenated inspectable text from every event
        whose terminating blank line landed in this chunk (or in a
        previous chunk's tail combined with this one). A chunk that
        ends mid-event produces an empty string; the data is held in
        ``_pending_data`` and emitted when the terminator arrives.
        """
        buf = self._pending_line + chunk_text
        self._pending_line = ""

        # If after gluing we still have an absurdly long unterminated
        # line, drop it and reset. This is the cap that protects the
        # inner re-assembly from an upstream that never terminates a
        # line.
        out: list[str] = []
        lines = buf.splitlines(keepends=True)
        for raw_line in lines:
            if not raw_line.endswith(("\n", "\r", "\r\n")):
                # Tail of the chunk -- save for the next call.
                if len(raw_line) > _MAX_STREAM_CHUNK_BYTES:
                    # Pathological: a single line longer than the per-
                    # chunk cap. Drop it; the stream will re-sync on
                    # the next ``\n``. Increment the malformed counter
                    # so operators see the failure mode.
                    self.dropped_frame_count += 1
                    self._pending_line = ""
                    continue
                self._pending_line = raw_line
                continue
            line = raw_line.rstrip("\r\n")
            if line == "":
                self._flush_event(out)
                continue
            if line.startswith("data:"):
                payload = line[len("data:") :]
                if payload.startswith(" "):
                    payload = payload[1:]
                self._pending_data.append(payload)
                self._pending_data_bytes += len(payload)
                if self._pending_data_bytes > _MAX_STREAM_CHUNK_BYTES:
                    # An assembled event larger than the per-chunk cap
                    # is dropped: re-assembling it would exhaust memory
                    # and JSON parsing would explode the working set.
                    self.dropped_frame_count += 1
                    self._pending_data.clear()
                    self._pending_data_bytes = 0
                continue
            if self._inspect_all_lines:
                for prefix in _SSE_NON_DATA_PREFIXES:
                    if line.startswith(prefix):
                        extra = line[len(prefix) :]
                        if extra.startswith(" "):
                            extra = extra[1:]
                        if extra:
                            out.append(extra)
                        break
        # NOTE: deliberately do NOT call ``_flush_event`` at end-of-
        # chunk. A ``data:`` line whose JSON value happens to span this
        # chunk boundary has not been fully received yet; we wait for
        # the blank-line dispatch in a later chunk.
        return "".join(out)

    def finalize(self) -> str:
        """Flush any pending event at end-of-stream.

        Some upstreams omit the trailing blank line on the last event;
        the streaming forward path calls this once after
        ``aiter_bytes()`` exhausts so any tail event still gets seen.
        """
        out: list[str] = []
        if self._pending_line:
            # Treat a terminator-less tail as a complete line if it
            # happens to be a ``data:`` line. Otherwise discard.
            line = self._pending_line.rstrip("\r\n")
            self._pending_line = ""
            if line.startswith("data:"):
                payload = line[len("data:") :]
                if payload.startswith(" "):
                    payload = payload[1:]
                self._pending_data.append(payload)
        self._flush_event(out)
        return "".join(out)

    def _accumulate_tool_calls(self, obj: dict[str, Any]) -> None:
        """Reassemble fragmented ``delta.tool_calls[]`` across SSE events.

        Queues an index onto :attr:`pending_tool_calls` the first time a
        non-empty ``function.name`` is seen for it, so the forward path
        can gate before the arguments finish streaming.

        Defensive throughout: a hostile or merely sloppy upstream can
        send a non-list ``tool_calls``, a missing ``index``, or a name
        split across events. Anything unparseable is skipped rather than
        raised -- this runs inside the inspection path and must never be
        the reason a stream dies.
        """
        choices = obj.get("choices")
        if not isinstance(choices, list):
            return

        for choice in choices:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                # A buffered (non-streaming) event carries the text under
                # ``message`` rather than ``delta``; count it too so the
                # output budget is not blind to that shape.
                message = choice.get("message")
                if isinstance(message, dict):
                    self._count_output(message)
                continue
            self._count_output(delta)
            fragments = delta.get("tool_calls")
            if not isinstance(fragments, list):
                continue

            for frag in fragments:
                if not isinstance(frag, dict):
                    continue
                raw_index = frag.get("index", 0)
                # bool is an int subclass; reject it explicitly.
                if isinstance(raw_index, bool) or not isinstance(raw_index, int):
                    continue
                fn = frag.get("function")
                if not isinstance(fn, dict):
                    continue

                slot = self.tool_calls.setdefault(raw_index, {"name": "", "arguments": ""})

                name_frag = fn.get("name")
                if isinstance(name_frag, str) and name_frag:
                    had_name = bool(slot["name"])
                    # Some shims split the name across events; concatenate
                    # rather than overwrite so a two-part name resolves.
                    slot["name"] += name_frag
                    if not had_name:
                        self.pending_tool_calls.append(raw_index)

                args_frag = fn.get("arguments")
                if isinstance(args_frag, str):
                    slot["arguments"] += args_frag

    # Fields that carry model output. ``reasoning``/``reasoning_content``
    # count because a reasoning model spends real generation budget on
    # them and they stream to the client like any other text.
    _OUTPUT_TEXT_FIELDS = ("content", "text", "reasoning", "reasoning_content")

    def _count_output(self, holder: dict[str, Any]) -> None:
        """Add this delta's / message's text length to the output counter."""
        for key in self._OUTPUT_TEXT_FIELDS:
            value = holder.get(key)
            if isinstance(value, str):
                self.output_char_count += len(value)

    def _flush_event(self, out: list[str]) -> None:
        if not self._pending_data:
            return
        payload = "\n".join(self._pending_data)
        self._pending_data.clear()
        self._pending_data_bytes = 0
        if payload in ("[DONE]", ""):
            return
        try:
            obj = json.loads(payload)
        except json.JSONDecodeError:
            # Round 9 ``sse-unparseable-json-event-leaks-raw-bytes``
            # closure: pre-fix swallowed the parse error and counted
            # ``dropped_frame_count`` only, while the outer raw-byte
            # forward path released the event's raw bytes to the
            # client (the multi-``data:`` smuggle pattern). Flag the
            # malformed-event condition so the forward path can abort
            # via ``_emit_upstream_error_abort(reason="upstream_sse_
            # malformed")`` BEFORE the bytes leak.
            self.dropped_frame_count += 1
            self.malformed_event_seen = True
            return
        if not isinstance(obj, dict):
            self.dropped_frame_count += 1
            self.malformed_event_seen = True
            return

        self._accumulate_tool_calls(obj)

        # Round 15 ``sse-event-level-fields-bypass-inspection`` closure
        # (F-R15-2): pre-fix the HTTP SSE path inspected ONLY
        # ``choices[i].delta``. Event-level siblings -- ``id``,
        # ``system_fingerprint``, ``model``, ``error.message``,
        # ``usage`` (non-int leaf strings if a vendor adds them), and
        # any non-standard top-level field -- were forwarded verbatim
        # with their raw bytes already buffered in the outer chunk
        # buffer. The realtime/WS path (R14) walks the FULL event
        # dict; the asymmetry let a hostile upstream (or any upstream
        # populating these fields with classified content -- vendor
        # fingerprints, error bodies, multi-tenant model strings)
        # smuggle a marker past INSPECTION on the HTTP path.
        #
        # Post-fix: walk the whole event dict via
        # :func:`_collect_inspectable_strings` with the event-level
        # structural-key skip set. The ``choices`` array is excluded
        # from this walk because its contents are inspected with the
        # delta-level structural contract below; including it here
        # would either double-inspect every delta string (cheap but
        # noisy) or require the walker to know about choices internals.
        # Stripping ``choices`` at this layer is the minimal-coupling
        # split.
        event_for_inspection = {k: v for k, v in obj.items() if k != "choices"}
        # Validate event-level structural fields ahead of the walk so a
        # hostile upstream's wrong-VALUE in (e.g.) ``object`` -- a
        # closed-enum field that ought to be ``chat.completion.chunk``
        # / ``chat.completion`` / ``text_completion`` -- aborts the
        # stream rather than slipping through with the marker.
        saw_event_structural_abort = False
        for ek, ev in event_for_inspection.items():
            if (
                isinstance(ek, str)
                and ek in _SSE_EVENT_STRUCTURAL_KEYS
                and _validate_event_top_level_structural_field(ek, ev) == _STRUCTURAL_ABORT
            ):
                saw_event_structural_abort = True
                break
        event_strings = _collect_inspectable_strings(event_for_inspection, _event_top_level=True)
        if isinstance(event_strings, _DepthSentinelList):
            # Mirror the delta-level depth-sentinel behavior: the
            # outer raw bytes are already buffered, so abort via the
            # same ``upstream_delta_too_deep`` path rather than fail-
            # open truncating.
            out.extend(event_strings)
            self.dropped_frame_count += 1
            self.malformed_event_seen = True
            self.delta_too_deep_seen = True
            return
        out.extend(event_strings)
        if saw_event_structural_abort:
            self.dropped_frame_count += 1
            self.malformed_event_seen = True
            return

        choices = obj.get("choices")
        if not isinstance(choices, list):
            return
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            # Round 17 ``choices[i]-sibling-fields-uninspected`` (F-R17-1)
            # closure: walk the choice dict (minus ``delta``, which is
            # walked separately with the delta-level structural contract
            # below) so siblings of ``delta`` reach INSPECTION. Pre-fix
            # ``choices[i].text`` (``/v1/completions`` legacy streaming),
            # ``choices[i].message.content`` (chat.completion buffered-
            # as-SSE), ``choices[i].logprobs.content[].token``, and the
            # choice-level ``finish_reason`` were all skipped: F-R15-2
            # stripped ``choices`` from the event-top walk to avoid
            # double-walking ``delta``, but the matching choice-level
            # loop only re-included ``delta``. Same walker-scope class
            # as F-R15-2, one level deeper into the event tree.
            #
            # Validate choice-level structural fields ahead of the walk
            # so a wrong-VALUE in (e.g.) ``choices[i].finish_reason``
            # (right type, not in the enum -- a smuggle vector when the
            # marker is relocated from ``delta.finish_reason`` to the
            # choice-level field) aborts the stream via the malformed
            # event path rather than slipping through.
            saw_choice_structural_abort = False
            for ck, cv in choice.items():
                if (
                    isinstance(ck, str)
                    and ck in _SSE_CHOICE_STRUCTURAL_KEYS
                    and _validate_choice_structural_field(ck, cv) == _STRUCTURAL_ABORT
                ):
                    saw_choice_structural_abort = True
                    break
            choice_strings = _collect_inspectable_strings(choice, _choice_top_level=True)
            if isinstance(choice_strings, _DepthSentinelList):
                # Mirror the delta-level depth-sentinel behavior: the
                # outer raw bytes are already buffered, so abort via the
                # same ``upstream_delta_too_deep`` path rather than
                # fail-open truncating.
                out.extend(choice_strings)
                self.dropped_frame_count += 1
                self.malformed_event_seen = True
                self.delta_too_deep_seen = True
                return
            out.extend(choice_strings)
            if saw_choice_structural_abort:
                self.dropped_frame_count += 1
                self.malformed_event_seen = True
                return

            delta = choice.get("delta")
            if not isinstance(delta, dict):
                continue
            # Round 9 ``sse-delta-fields-default-allow`` /
            # ``sse-tool-call-function-description-uninspected``
            # closure: default-deny via recursive walk. Every string
            # value under ``delta`` (and nested dicts / lists) is
            # inspected unless the field's key is in
            # :data:`_SSE_DELTA_STRUCTURAL_KEYS` AND the structural
            # field's value matches its enumerated wire contract
            # (Round 11 ``sse-delta-structural-keys-denylist-content-
            # bypass`` closure -- the skip is now scoped to the
            # top-level delta only and is gated on a per-field
            # validator). Replaces the pre-fix fixed allowlist of
            # ``content`` / ``refusal`` / ``reasoning`` /
            # ``reasoning_content`` / ``audio.transcript`` +
            # ``tool_calls[*].function.{name, arguments}`` which
            # silently bypassed any new upstream text-bearing field
            # (``thinking``, ``audio.text``, ``private_reasoning``,
            # ``function.description``, etc.).
            #
            # Round 11 ``sse-delta-structural-keys-denylist-content-
            # bypass`` closure: also check the validator's outcome
            # for every top-level structural key. If any structural
            # key carries a wrong-VALUE (e.g. ``delta.role="(S//NF)"``
            # — right type, not in the enumerated set) flag the event
            # as malformed so the forward path aborts the stream.
            # ``_STRUCTURAL_WALK`` (wrong type entirely, e.g.
            # ``delta.type={"nested":"(S//NF)"}``) is not flagged
            # here — the walker inspects the nested strings via the
            # standard inspection pipeline so any embedded marker is
            # caught by the INSPECTION block path.
            saw_structural_abort = False
            for s_key, s_value in delta.items():
                if (
                    isinstance(s_key, str)
                    and s_key in _SSE_DELTA_STRUCTURAL_KEYS
                    and _validate_top_level_structural_field(s_key, s_value) == _STRUCTURAL_ABORT
                ):
                    saw_structural_abort = True
                    break
            collected = _collect_inspectable_strings(delta, _top_level=True)
            if isinstance(collected, _DepthSentinelList):
                # Round 11 ``sse-delta-recursive-walk-depth-bypass``
                # closure: the walker hit the recursion cap. The deep
                # bytes are already in the outer raw buffer and would
                # leak when the next terminator arrives; flag the
                # depth-exceeded condition so the forward path aborts
                # via ``upstream_delta_too_deep`` instead of fail-open
                # truncating inspection. Any strings the walker did
                # collect before tripping the cap are still added so
                # cross-chunk inspection accounting stays consistent.
                out.extend(collected)
                self.dropped_frame_count += 1
                self.malformed_event_seen = True
                self.delta_too_deep_seen = True
                return
            out.extend(collected)
            if saw_structural_abort:
                self.dropped_frame_count += 1
                self.malformed_event_seen = True
                return


def _extract_sse_content(chunk_text: str, *, inspect_all_lines: bool = False) -> str:
    """Single-shot SSE content extractor (legacy, no cross-chunk state).

    Round 7: the streaming forward path uses :class:`_SSEBuffer`
    directly so cross-chunk events survive. This thin wrapper preserves
    the historical function signature for callers that pass a whole
    SSE payload in one string (unit tests, the realtime handler's
    one-shot inspection path) -- it just builds a one-off buffer and
    finalizes it.

    Per the WHATWG EventSource spec, multiple consecutive ``data:``
    lines within a single event get joined with ``\\n`` before being
    delivered. OpenAI ships one event per data line so this almost
    never matters in practice, but other OpenAI-compatible upstreams
    (LiteLLM, vLLM with prompt-streaming) do emit multi-line events.
    Coalesce them so INSPECTION sees the full text.
    """
    buf = _SSEBuffer(inspect_all_lines=inspect_all_lines)
    out = buf.feed(chunk_text)
    out += buf.finalize()
    return out


def _malformed_abort_tokens(buf: _SSEBuffer) -> tuple[str, str]:
    """Return the ``(reason_token, reason_detail)`` pair for a streaming
    abort triggered by a malformed SSE event.

    Round 11 ``sse-delta-recursive-walk-depth-bypass`` closure splits
    the abort token so dashboards can distinguish a JSON-parse-failure
    abort (``upstream_sse_malformed``) from a delta-too-deep abort
    (``upstream_delta_too_deep``). Both still route through
    :meth:`SignetApp._emit_upstream_error_abort` with the upstream
    status and land in the ``pipeline.upstream`` audit row.
    """
    if buf.delta_too_deep_seen:
        return (
            "upstream_delta_too_deep",
            (
                "upstream SSE delta exceeded the "
                f"{_MAX_JSON_DEPTH}-level nesting cap; aborting stream "
                "to prevent smuggled-content leak past the inspection "
                "walker"
            ),
        )
    return (
        "upstream_sse_malformed",
        (
            "upstream SSE event payload could not be parsed as JSON; "
            "aborting stream to prevent raw-byte leak"
        ),
    )
