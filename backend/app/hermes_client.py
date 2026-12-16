"""Hermes ACP client: a pool of agent processes keyed by app session.

There are no user accounts in MAI-Agent: the unit of context is the app
session id (a UUID string). Each app session maps to one Hermes session
(``hermes_session_id``); the conversation transcript and agent memory live
in Hermes' own session store (``state.db``). A stored session is restored
with ACP ``session/load``, which per the ACP spec replays the prior
transcript back to the client as ``session_update`` notifications — the
backend captures that replay as its history source instead of duplicating
the transcript in its own database.
"""

import asyncio
import logging
import os
import shlex
import uuid
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic
from typing import Any

from acp import PROTOCOL_VERSION, Client, RequestError, connect_to_agent
from acp.schema import (
    AgentMessageChunk,
    ClientCapabilities,
    Implementation,
    HttpMcpServer,
    RequestPermissionResponse,
    ImageContentBlock,
    TextContentBlock,
    UserMessageChunk,
)

from app.config import get_settings
from app.guardrails import GuardRequest, create_input_guard, get_refusal_response

logger = logging.getLogger(__name__)


class HermesUnavailableError(RuntimeError):
    """Raised when the configured Hermes ACP process cannot be used."""


class HermesSessionLoadError(HermesUnavailableError):
    """The agent explicitly rejected loading a stored session."""


IMAGE_INLINE_INSTRUCTION = (
    "К сообщению прикреплено изображение; оно передано тебе inline — пиксели доступны. "
    "Проанализируй изображение непосредственно, не вызывая инструменты и не читая файлы. "
    "Ответь по его содержимому.\n\n"
)


def with_image_instruction(text: str) -> str:
    """Return the prompt text with the inline-image instruction prepended."""
    return IMAGE_INLINE_INSTRUCTION + text


class HermesCallbacks(Client):
    """ACP client callbacks."""

    def __init__(self) -> None:
        self.messages: list[str] = []
        self.replay: list[dict[str, str]] = []
        self.replaying = False

    def _append_replay(self, role: str, delta: str) -> None:
        if self.replay and self.replay[-1]["role"] == role:
            self.replay[-1]["content"] += delta
        else:
            self.replay.append({"role": role, "content": delta})

    async def session_update(self, session_id: str, update: Any, **kwargs: Any) -> None:
        if self.replaying:
            if isinstance(update, UserMessageChunk) and isinstance(update.content, TextContentBlock):
                self._append_replay("user", update.content.text)
            elif isinstance(update, AgentMessageChunk) and isinstance(update.content, TextContentBlock):
                self._append_replay("assistant", update.content.text)
            return
        if isinstance(update, AgentMessageChunk) and isinstance(update.content, TextContentBlock):
            self.messages.append(update.content.text)

    async def request_permission(self, session_id: str, tool_call: Any, options: Any, **kwargs: Any):
        return RequestPermissionResponse(outcome={"outcome": "cancelled"})

    async def ext_method(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        raise RequestError.method_not_found(method)

    async def ext_notification(self, method: str, params: dict[str, Any]) -> None:
        raise RequestError.method_not_found(method)


@dataclass
class HermesProcess:
    process: asyncio.subprocess.Process
    connection: Any
    callbacks: HermesCallbacks
    session_id: str
    last_used: float = field(default_factory=monotonic)
    history: list[dict[str, str]] = field(default_factory=list)


@dataclass
class SessionLock:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0


class HermesClientManager:
    def __init__(self) -> None:
        self._processes: dict[str, HermesProcess] = {}
        self._locks: dict[str, SessionLock] = {}
        self._starting = 0
        self._input_guard = None

    @asynccontextmanager
    async def _session(self, session_id: str):
        entry = self._locks.setdefault(session_id, SessionLock())
        entry.users += 1
        try:
            async with entry.lock:
                yield
        finally:
            entry.users -= 1
            if not entry.users:
                del self._locks[session_id]

    async def _stop_process(self, process: asyncio.subprocess.Process, connection: Any) -> None:
        if connection is not None:
            with suppress(Exception):
                await asyncio.wait_for(connection.close(), timeout=2)
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except TimeoutError:
                with suppress(ProcessLookupError):
                    process.kill()
                await process.wait()

    async def _start(self, session_id: str, hermes_session_id: str | None) -> HermesProcess:
        settings = get_settings()
        if settings.acp_transport != "stdio":
            raise HermesUnavailableError("Only ACP stdio transport is supported")
        try:
            command = shlex.split(settings.hermes_command)
        except ValueError as exc:
            raise HermesUnavailableError("Invalid HERMES_COMMAND") from exc
        if not command:
            raise HermesUnavailableError("HERMES_COMMAND is empty")
        cwd = Path(settings.hermes_cwd).resolve()
        if not cwd.is_dir():
            raise HermesUnavailableError(f"Hermes working directory does not exist: {cwd}")

        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                cwd=str(cwd),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                limit=50 * 1024 * 1024,
                env=os.environ.copy(),
            )
        except OSError as exc:
            raise HermesUnavailableError("Unable to start Hermes ACP") from exc

        connection = None
        try:
            if process.stdin is None or process.stdout is None:
                raise HermesUnavailableError("Hermes ACP process did not expose stdio pipes")
            callbacks = HermesCallbacks()
            connection = connect_to_agent(
                callbacks, process.stdin, process.stdout, use_unstable_protocol=True
            )
            timeout = settings.acp_startup_timeout_seconds
            await asyncio.wait_for(
                connection.initialize(
                    protocol_version=PROTOCOL_VERSION,
                    client_capabilities=ClientCapabilities(),
                    client_info=Implementation(name="mai-agent-backend", version="0.1.0"),
                ),
                timeout=timeout,
            )
            mcp_server = HttpMcpServer(
                name="mai-agent",
                url=settings.mcp_public_url,
                headers=[],
                type="http",
            )
            if hermes_session_id is None:
                session = await asyncio.wait_for(
                    connection.new_session(cwd=str(cwd), mcp_servers=[mcp_server]),
                    timeout=timeout,
                )
                hermes_session_id = session.session_id
                history: list[dict[str, str]] = []
            else:
                try:
                    callbacks.replaying = True
                    try:
                        loaded = await asyncio.wait_for(
                            connection.load_session(
                                cwd=str(cwd),
                                session_id=hermes_session_id,
                                mcp_servers=[mcp_server],
                            ),
                            timeout=timeout,
                        )
                    finally:
                        callbacks.replaying = False
                except RequestError as exc:
                    raise HermesSessionLoadError("Hermes rejected the stored session") from exc
                if loaded is None or not loaded.model_fields_set:
                    raise HermesSessionLoadError("Hermes no longer has the stored session")
                history = list(callbacks.replay)
            return HermesProcess(
                process, connection, callbacks, hermes_session_id, history=history
            )
        except (HermesUnavailableError, asyncio.CancelledError):
            await self._stop_process(process, connection)
            raise
        except Exception as exc:
            await self._stop_process(process, connection)
            detail = (
                "Hermes ACP startup timed out"
                if isinstance(exc, TimeoutError) else "Hermes ACP startup failed"
            )
            raise HermesUnavailableError(detail) from exc

    async def _open(self, session_id: str, previous_id: str | None) -> HermesProcess:
        entry = self._processes.get(session_id)
        if entry is not None and entry.process.returncode is None:
            return entry
        await self._close_unlocked(session_id)
        await self.close_idle()
        if len(self._processes) + self._starting >= get_settings().hermes_max_processes:
            raise HermesUnavailableError("Hermes is busy. Please retry.")
        self._starting += 1
        try:
            try:
                entry = await self._start(session_id, previous_id)
            except HermesSessionLoadError:
                logger.info("Opening a fresh Hermes session for app session %s", session_id)
                entry = await self._start(session_id, None)
            self._processes[session_id] = entry
            return entry
        finally:
            self._starting -= 1

    async def start_session(self, session_id: str) -> str:
        async with self._session(session_id):
            return (await self._open(session_id, None)).session_id

    async def reset_session(self, session_id: str) -> str:
        async with self._session(session_id):
            await self._close_unlocked(session_id)
            return (await self._open(session_id, None)).session_id

    async def prompt(
        self,
        session_id: str,
        hermes_session_id: str,
        text: str,
        content_blocks: dict[str, str] | None = None,
    ) -> tuple[str, str]:
        async with self._session(session_id):
            if self._input_guard is None:
                mode = get_settings().input_guard_mode
                self._input_guard = create_input_guard(mode)

            entry = await self._open(session_id, hermes_session_id)

            if self._input_guard.mode.value != "disabled":
                history = entry.history[-5:] if entry.history else []
                guard_request = GuardRequest(
                    request_id=str(uuid.uuid4()),
                    session_id=session_id,
                    surface="web_text",
                    text=text,
                    history=history,
                )
                verdict = self._input_guard.check(guard_request)
                if verdict.decision.value == "block":
                    return get_refusal_response(), entry.session_id

            entry.callbacks.messages.clear()
            prompt_blocks: list[Any] = [TextContentBlock(type="text", text=text)]
            if content_blocks is not None:
                prompt_blocks.append(
                    ImageContentBlock(
                        type="image",
                        data=content_blocks["data"],
                        mime_type=content_blocks["mime_type"],
                    )
                )
            try:
                response = await asyncio.wait_for(
                    entry.connection.prompt(session_id=entry.session_id, prompt=prompt_blocks),
                    timeout=get_settings().acp_prompt_timeout_seconds,
                )
            except asyncio.CancelledError:
                await self._close_unlocked(session_id)
                raise
            except Exception as exc:
                await self._close_unlocked(session_id)
                detail = (
                    "Hermes ACP prompt timed out"
                    if isinstance(exc, TimeoutError) else "Hermes ACP prompt failed"
                )
                raise HermesUnavailableError(detail) from exc
            finally:
                entry.last_used = monotonic()
            if response.stop_reason == "cancelled":
                raise HermesUnavailableError("Hermes ACP prompt was cancelled")
            if response.stop_reason not in ("end_turn", "max_tokens"):
                logger.warning("Hermes ACP prompt stop_reason=%s", response.stop_reason)
            answer = "".join(entry.callbacks.messages).strip()
            if answer:
                entry.history.append({"role": "user", "content": text})
                entry.history.append({"role": "assistant", "content": answer})
            return answer, entry.session_id

    async def history(self, session_id: str, hermes_session_id: str | None) -> list[dict[str, str]]:
        if hermes_session_id is None:
            return []
        async with self._session(session_id):
            entry = await self._open(session_id, hermes_session_id)
            return [dict(item) for item in entry.history]

    async def close_session(self, session_id: str) -> None:
        async with self._session(session_id):
            await self._close_unlocked(session_id)

    async def _close_unlocked(self, session_id: str) -> None:
        entry = self._processes.pop(session_id, None)
        if entry is not None:
            await self._stop_process(entry.process, entry.connection)

    async def close_idle(self) -> None:
        deadline = monotonic() - get_settings().hermes_idle_timeout_seconds
        for session_id, entry in list(self._processes.items()):
            if session_id in self._locks or self._processes.get(session_id) is not entry:
                continue
            if entry.process.returncode is not None or entry.last_used <= deadline:
                async with self._session(session_id):
                    await self._close_unlocked(session_id)

    async def reap_idle(self) -> None:
        while True:
            await asyncio.sleep(30)
            await self.close_idle()

    async def close_all(self) -> None:
        for session_id in list(self._processes):
            async with self._session(session_id):
                await self._close_unlocked(session_id)


hermes_manager = HermesClientManager()