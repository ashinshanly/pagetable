"""PageTable Python SDK middleware: message compaction, @paged_tool decorator, and proxy URL helpers.

Drop-in integration layer for OpenAI, Anthropic, LangGraph, CrewAI, and custom
Python agent loops — zero third-party dependencies.
"""

from __future__ import annotations

import functools
import inspect
import json
from typing import Any, Callable, Mapping, Sequence, TypeVar

from .client import (
    AllocateResult,
    CompactedContext,
    LocalMMU,
    PageFaultResult,
    PageKind,
    ProtectionRing,
    SearchHit,
    estimate_tokens,
    format_page_descriptor,
    format_quarantine_tombstone,
)

F = TypeVar("F", bound=Callable[..., Any])

import re

_PTE_PREFIX = "[PAGETABLE PTE |"
_QUARANTINE_PREFIX = "[PAGETABLE QUARANTINE |"
_RING_DENIED_PREFIX = "[PAGETABLE RING_DENIED |"
_ERASED_PREFIX = "[PAGETABLE ERASED |"
_STUB_ID_RE = re.compile(
    r"^\s*\[PAGETABLE\s+(?:PTE|QUARANTINE|ERASED|RING_DENIED)\s*\|\s*id=(pg_[A-Za-z0-9_]+)\b"
)


# ---------------------------------------------------------------------------
# Proxy URL & Environment Helpers
# ---------------------------------------------------------------------------


def openai_base_url(proxy_url: str = "http://127.0.0.1:7331") -> str:
    """Return an OpenAI-SDK-compatible base URL targeting the local PageTable proxy.

    Example::

        from openai import OpenAI
        from pagetable_sdk import openai_base_url

        client = OpenAI(base_url=openai_base_url())
    """
    base = proxy_url.rstrip("/")
    if base.endswith("/v1"):
        return base
    return f"{base}/v1"


def anthropic_base_url(proxy_url: str = "http://127.0.0.1:7331") -> str:
    """Return an Anthropic-SDK-compatible base URL targeting the local PageTable proxy.

    Anthropic SDKs append ``/v1/messages`` automatically, so any trailing ``/v1``
    is normalized away.

    Example::

        from anthropic import Anthropic
        from pagetable_sdk import anthropic_base_url

        client = Anthropic(base_url=anthropic_base_url())
    """
    base = proxy_url.rstrip("/")
    if base.endswith("/v1"):
        return base[:-3]
    return base


def openai_proxy_env(
    proxy_url: str = "http://127.0.0.1:7331",
    *,
    api_key: str | None = None,
) -> dict[str, str]:
    """Build environment variables routing OpenAI SDK traffic through the PageTable proxy."""
    env: dict[str, str] = {"OPENAI_BASE_URL": openai_base_url(proxy_url)}
    if api_key is not None:
        env["OPENAI_API_KEY"] = api_key
    return env


def anthropic_proxy_env(
    proxy_url: str = "http://127.0.0.1:7331",
    *,
    api_key: str | None = None,
) -> dict[str, str]:
    """Build environment variables routing Anthropic SDK traffic through the PageTable proxy."""
    env: dict[str, str] = {"ANTHROPIC_BASE_URL": anthropic_base_url(proxy_url)}
    if api_key is not None:
        env["ANTHROPIC_API_KEY"] = api_key
    return env


# ---------------------------------------------------------------------------
# @paged_tool Decorator
# ---------------------------------------------------------------------------


def _serialize_tool_output(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list)):
        return json.dumps(value, indent=2, ensure_ascii=False, default=str)
    return str(value)


def _format_allocation_output(
    raw_value: Any,
    alloc: AllocateResult,
    *,
    return_raw_if_resident: bool = True,
) -> Any:
    if not alloc.admitted:
        reason = alloc.denial_reason or "Hardware Protection Ring violation"
        return (
            f"{_RING_DENIED_PREFIX} id={alloc.entry.id} | ring=R{int(alloc.entry.ring)}]\n"
            f"Label: {alloc.entry.label} | Reason: {reason}"
        )

    if alloc.entry.status == "quarantined":
        return format_quarantine_tombstone(alloc.entry)

    if alloc.entry.status == "swapped":
        return format_page_descriptor(alloc.entry)

    if alloc.scan.action == "sanitize":
        return alloc.scan.sanitized_content

    if return_raw_if_resident:
        return raw_value
    return alloc.scan.sanitized_content


def paged_tool(
    mmu: LocalMMU,
    ring: ProtectionRing = ProtectionRing.RING_3_UNTRUSTED,
    *,
    kind: PageKind = "tool_result",
    label: str | None = None,
    origin: str | None = None,
    branch_id: str = "main",
    tags: Sequence[str] | None = None,
    force_swap: bool = False,
    parent_ids: Sequence[str] | None = None,
    return_raw_if_resident: bool = True,
) -> Callable[[F], F]:
    """Decorator that runs any sync or async agent tool through the PageTable MMU.

    Automatically:
      1. Allocates the tool's output in ``mmu`` under ``ring`` (default ``RING_3_UNTRUSTED``).
      2. Scans for prompt injection, memory poisoning, Unicode smuggling, tool hijacks,
         and exfiltration — returning a safe quarantine tombstone if blocked.
      3. Auto-pages oversized outputs to SQLite virtual swap and returns a compact
         Page Table Descriptor (PTE) instead of bloating the LLM context window.

    The most recent :class:`AllocateResult` is stored on ``wrapped.last_allocation``.
    """

    def decorator(fn: F) -> F:
        tool_name = fn.__name__
        resolved_label = label or f"tool:{tool_name}"
        resolved_origin = origin or f"tool://{tool_name}"
        tag_tuple = tuple(tags) if tags else (tool_name,)

        def _process_output(raw_value: Any, wrapper_obj: Any) -> Any:
            serialized = _serialize_tool_output(raw_value)
            alloc = mmu.allocate(
                serialized,
                kind=kind,
                label=resolved_label,
                origin=resolved_origin,
                ring=ring,
                branch_id=branch_id,
                parent_ids=parent_ids,
                tags=tag_tuple,
                force_swap=force_swap,
            )
            wrapper_obj.last_allocation = alloc
            return _format_allocation_output(
                raw_value, alloc, return_raw_if_resident=return_raw_if_resident
            )

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                raw_value = await fn(*args, **kwargs)
                return _process_output(raw_value, async_wrapper)

            async_wrapper.last_allocation = None  # type: ignore[attr-defined]
            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            raw_value = fn(*args, **kwargs)
            return _process_output(raw_value, sync_wrapper)

        sync_wrapper.last_allocation = None  # type: ignore[attr-defined]
        return sync_wrapper  # type: ignore[return-value]

    return decorator


# ---------------------------------------------------------------------------
# PageTableMiddleware — Drop-In Message Array Compaction & Tool Wrapper
# ---------------------------------------------------------------------------


def _extract_message_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, Mapping):
                if "text" in block and isinstance(block["text"], str):
                    parts.append(block["text"])
                elif "content" in block:
                    parts.append(_extract_message_text(block["content"]))
        return "\n".join(parts)
    return _serialize_tool_output(content)


def _is_already_compacted(text: str) -> bool:
    stripped = text.lstrip()
    return (
        stripped.startswith(_PTE_PREFIX)
        or stripped.startswith(_QUARANTINE_PREFIX)
        or stripped.startswith(_RING_DENIED_PREFIX)
        or stripped.startswith(_ERASED_PREFIX)
    )


class PageTableMiddleware:
    """Drop-in context compaction & NX protection middleware for Python LLM agent loops.

    Keeps leading Ring-0 system prompts pinned verbatim for 100% KV-cache prefix
    stability, auto-pages oversized tool outputs & evicted cold turns into compact
    Page Table Descriptors, and quarantines Ring-3 NX / prompt-injection payloads.
    """

    def __init__(
        self,
        mmu: LocalMMU | None = None,
        *,
        branch_id: str = "main",
        protect_tool_ring: ProtectionRing = ProtectionRing.RING_3_UNTRUSTED,
        keep_recent_turns: int = 2,
    ) -> None:
        self.mmu = mmu if mmu is not None else LocalMMU()
        self.branch_id = branch_id
        self.protect_tool_ring = protect_tool_ring
        self.keep_recent_turns = max(0, int(keep_recent_turns))

    def compact_messages(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        branch_id: str | None = None,
    ) -> CompactedContext:
        """Compact a list of OpenAI/Anthropic-style chat messages via the MMU."""
        active_branch = branch_id or self.branch_id
        total_msgs = len(messages)
        recent_cutoff = max(0, total_msgs - self.keep_recent_turns)

        original_tokens = 0
        out_messages: list[dict[str, Any]] = []
        allocated_refs: list[tuple[int, str, bool]] = []  # (msg_index, page_id, protect_recent)
        swapped_page_ids: list[str] = []
        quarantined_page_ids: list[str] = []
        seen_swapped: set[str] = set()
        seen_quarantined: set[str] = set()
        kv_prefix_stable = True
        in_leading_system = True

        for idx, raw_msg in enumerate(messages):
            msg = dict(raw_msg)
            role = str(msg.get("role", "user")).lower()
            text = _extract_message_text(msg.get("content"))
            msg_tokens = estimate_tokens(text)
            original_tokens += msg_tokens

            # Preserve already-compacted PTE descriptors / quarantine tombstones idempotently,
            # while scrubbing any PTE stub whose underlying page was later cascade-forgotten.
            if _is_already_compacted(text):
                if role not in ("system", "developer"):
                    in_leading_system = False
                m_stub = _STUB_ID_RE.match(text)
                if m_stub:
                    ref_id = m_stub.group(1)
                    ref_page = self.mmu.get_page(ref_id, branch_id=active_branch)
                    if ref_page is not None:
                        if ref_page.status == "erased":
                            msg["content"] = f"{_ERASED_PREFIX} id={ref_id} | cryptographically shredded]"
                        elif ref_page.status == "quarantined":
                            msg["content"] = format_quarantine_tombstone(ref_page)
                            if ref_id not in seen_quarantined:
                                seen_quarantined.add(ref_id)
                                quarantined_page_ids.append(ref_id)
                        elif ref_page.status == "swapped":
                            if ref_id not in seen_swapped:
                                seen_swapped.add(ref_id)
                                swapped_page_ids.append(ref_id)
                out_messages.append(msg)
                continue

            if role in ("system", "developer"):
                if text:
                    self.mmu.allocate(
                        text,
                        kind="system",
                        label=f"system:msg_{idx}",
                        origin="kernel://system_prompt",
                        ring=ProtectionRing.RING_0_KERNEL,
                        branch_id=active_branch,
                        pin=True,
                    )
                out_messages.append(msg)
                continue

            in_leading_system = False

            # Assistant turns containing only tool_calls (empty text) pass through untouched.
            if role == "assistant" and not text.strip():
                out_messages.append(msg)
                continue

            if role == "tool":
                tool_label = str(
                    msg.get("name") or msg.get("tool_call_id") or f"tool_{idx}"
                )
                alloc = self.mmu.allocate(
                    text,
                    kind="tool_result",
                    label=f"tool:{tool_label}",
                    origin=f"tool://{tool_label}",
                    ring=self.protect_tool_ring,
                    branch_id=active_branch,
                )
                entry = alloc.entry
                if not alloc.admitted:
                    msg["content"] = (
                        f"{_RING_DENIED_PREFIX} id={entry.id} | ring=R{int(entry.ring)}]\n"
                        f"Reason: {alloc.denial_reason}"
                    )
                    if entry.id not in seen_quarantined:
                        seen_quarantined.add(entry.id)
                        quarantined_page_ids.append(entry.id)
                elif entry.status == "quarantined":
                    msg["content"] = format_quarantine_tombstone(entry)
                    if entry.id not in seen_quarantined:
                        seen_quarantined.add(entry.id)
                        quarantined_page_ids.append(entry.id)
                elif entry.status == "swapped":
                    msg["content"] = format_page_descriptor(entry)
                    if entry.id not in seen_swapped:
                        seen_swapped.add(entry.id)
                        swapped_page_ids.append(entry.id)
                elif alloc.scan.action == "sanitize":
                    msg["content"] = alloc.scan.sanitized_content
                    allocated_refs.append((len(out_messages), entry.id, False))
                else:
                    allocated_refs.append((len(out_messages), entry.id, False))
                out_messages.append(msg)
                continue

            if role == "user":
                alloc = self.mmu.allocate(
                    text,
                    kind="user",
                    label=f"user:turn_{idx}",
                    origin="user://stdin",
                    ring=ProtectionRing.RING_1_USER,
                    branch_id=active_branch,
                )
                entry = alloc.entry
                is_recent = idx >= recent_cutoff
                if entry.status == "swapped" and not is_recent:
                    msg["content"] = format_page_descriptor(entry)
                    if entry.id not in seen_swapped:
                        seen_swapped.add(entry.id)
                        swapped_page_ids.append(entry.id)
                elif alloc.scan.action == "sanitize":
                    msg["content"] = alloc.scan.sanitized_content
                    allocated_refs.append((len(out_messages), entry.id, is_recent))
                else:
                    allocated_refs.append((len(out_messages), entry.id, is_recent))
                out_messages.append(msg)
                continue

            # Assistant or other conversational messages.
            alloc = self.mmu.allocate(
                text,
                kind="assistant",
                label=f"assistant:turn_{idx}",
                origin="agent://assistant",
                ring=ProtectionRing.RING_2_WORKSPACE,
                branch_id=active_branch,
            )
            entry = alloc.entry
            is_recent = idx >= recent_cutoff
            if entry.status == "quarantined":
                msg["content"] = format_quarantine_tombstone(entry)
                if entry.id not in seen_quarantined:
                    seen_quarantined.add(entry.id)
                    quarantined_page_ids.append(entry.id)
            elif entry.status == "swapped" and not is_recent:
                msg["content"] = format_page_descriptor(entry)
                if entry.id not in seen_swapped:
                    seen_swapped.add(entry.id)
                    swapped_page_ids.append(entry.id)
            elif alloc.scan.action == "sanitize":
                msg["content"] = alloc.scan.sanitized_content
                allocated_refs.append((len(out_messages), entry.id, is_recent))
            else:
                allocated_refs.append((len(out_messages), entry.id, is_recent))
            out_messages.append(msg)

        # Second pass: reflect any earlier turns that were evicted to 'swapped' by later allocations.
        for msg_idx, page_id, is_recent in allocated_refs:
            if is_recent:
                continue
            page = self.mmu.get_page(page_id, branch_id=active_branch)
            if page is not None and page.status == "swapped":
                out_messages[msg_idx]["content"] = format_page_descriptor(page)
                if page_id not in seen_swapped:
                    seen_swapped.add(page_id)
                    swapped_page_ids.append(page_id)

        compacted_tokens = sum(
            estimate_tokens(_extract_message_text(m.get("content")))
            for m in out_messages
        )
        saved_tokens = max(0, original_tokens - compacted_tokens)

        return CompactedContext(
            messages=out_messages,
            original_tokens=original_tokens,
            compacted_tokens=compacted_tokens,
            saved_tokens=saved_tokens,
            swapped_page_ids=swapped_page_ids,
            quarantined_page_ids=quarantined_page_ids,
            kv_prefix_stable=kv_prefix_stable,
        )

    def paged_tool(
        self,
        ring: ProtectionRing | None = None,
        *,
        kind: PageKind = "tool_result",
        label: str | None = None,
        origin: str | None = None,
        branch_id: str | None = None,
        tags: Sequence[str] | None = None,
        force_swap: bool = False,
        parent_ids: Sequence[str] | None = None,
        return_raw_if_resident: bool = True,
    ) -> Callable[[F], F]:
        """Decorator bound to this middleware's MMU instance."""
        return paged_tool(
            self.mmu,
            ring=ring if ring is not None else self.protect_tool_ring,
            kind=kind,
            label=label,
            origin=origin,
            branch_id=branch_id or self.branch_id,
            tags=tags,
            force_swap=force_swap,
            parent_ids=parent_ids,
            return_raw_if_resident=return_raw_if_resident,
        )

    def page_fault(
        self,
        page_id: str,
        *,
        query: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
        max_tokens: int = 2000,
        branch_id: str | None = None,
        wrap_nx: bool = True,
    ) -> PageFaultResult:
        """Convenience wrapper around ``self.mmu.page_fault()``."""
        return self.mmu.page_fault(
            page_id,
            branch_id=branch_id or self.branch_id,
            query=query,
            start_line=start_line,
            end_line=end_line,
            max_tokens=max_tokens,
            wrap_nx=wrap_nx,
        )

    def search(
        self,
        query: str,
        *,
        limit: int = 10,
        branch_id: str | None = None,
    ) -> list[SearchHit]:
        """Convenience wrapper around ``self.mmu.search()``."""
        return self.mmu.search(
            query,
            branch_id=branch_id or self.branch_id,
            limit=limit,
        )
