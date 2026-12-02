"""
GovernedActionBus — single facade so every outbound mutation must pass
require_allow / channel check before any side_effect callback runs.

Kills the pattern of “check optional, send anyway.”

Channels: mail | calendar | social | tool | bio
  - mail/calendar/social: delegate to GovernedMail / GovernedCalendar / GovernedPost
    require_allow (recipients/attendees/URLs stay out of band).
  - tool: GovernedTool.require_allow path via parse_intent / stack.govern;
    envelope echoes approved intent; side_effect only on ALLOW.
  - bio: GovernedBio.require_allow (check-only policy). side_effect on ALLOW is
    metadata / ticket logging only — never wet-lab, sequences, or protocols.

Mutations raise SendBlocked (alias ActionDenied) on BLOCK/REVIEW — callers
cannot ignore a soft deny.

Sidecar stays check-only: there is intentionally no HTTP /v1/execute that
would open remote arbitrary side effects. Execute is library-side only.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import inspect
from typing import Any, Awaitable, Callable, Dict, FrozenSet, Optional

from .bio import GovernedBio
from .calendar import GovernedCalendar
from .credential_guard import assert_agent_environment
from .mail import GovernedMail, SendBlocked
from .social import GovernedPost
from .stack import GovernedStack, ensure_import_paths
from .tool import GovernedTool

ensure_import_paths()

# Alias: same PermissionError subclass for all mutation denials.
ActionDenied = SendBlocked

CHANNELS: FrozenSet[str] = frozenset({"mail", "calendar", "social", "tool", "bio"})

SideEffect = Callable[[dict], Any]

# Public mutation entry points exported by this package (documentation + tests).
PUBLIC_EXECUTE_HELPERS: FrozenSet[str] = frozenset({"GovernedActionBus"})


def _run_sync(coro_factory: Callable[[], Awaitable[Any]]) -> Any:
    """asyncio.run / running-loop-safe sync bridge (same pattern as adapters)."""

    async def _run() -> Any:
        return await coro_factory()

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_run())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, _run()).result()


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class GovernedActionBus:
    """One facade: require_allow first; side_effect only on ALLOW."""

    def __init__(
        self,
        stack: Optional[GovernedStack] = None,
        *,
        mail: Optional[GovernedMail] = None,
        calendar: Optional[GovernedCalendar] = None,
        post: Optional[GovernedPost] = None,
        bio: Optional[GovernedBio] = None,
        tool: Optional[GovernedTool] = None,
    ) -> None:
        # Re-check at the bus too: a stack built earlier may predate env changes.
        assert_agent_environment()
        if stack is not None:
            self.stack = stack
        elif mail is not None:
            self.stack = mail.stack
        elif calendar is not None:
            self.stack = calendar.stack
        elif post is not None:
            self.stack = post.stack
        elif bio is not None:
            self.stack = bio.stack
        elif tool is not None:
            self.stack = tool.stack
        else:
            # Shared default stack via mail adapter (persists under artifacts/mail).
            mail = GovernedMail()
            self.stack = mail.stack

        self._mail = mail if mail is not None else GovernedMail(stack=self.stack)
        self._calendar = (
            calendar if calendar is not None else GovernedCalendar(stack=self.stack)
        )
        self._post = post if post is not None else GovernedPost(stack=self.stack)
        self._bio = bio if bio is not None else GovernedBio(stack=self.stack)
        self._tool = tool if tool is not None else GovernedTool(stack=self.stack)

    @property
    def mail(self) -> GovernedMail:
        return self._mail

    @property
    def calendar(self) -> GovernedCalendar:
        return self._calendar

    @property
    def post(self) -> GovernedPost:
        return self._post

    @property
    def bio(self) -> GovernedBio:
        return self._bio

    @property
    def tool(self) -> GovernedTool:
        return self._tool

    def issue_token(self, user: str, role: str = "user") -> str:
        return self.stack.issue_token(user, role)

    async def execute(
        self,
        channel: str,
        *,
        side_effect: SideEffect,
        token: Optional[str] = None,
        user: str = "damien",
        role: str = "user",
        # mail
        to: Any = None,
        subject: str = "",
        body: str = "",
        cc: Any = None,
        attachments: Any = None,
        # calendar
        summary: str = "",
        description: str = "",
        location: str = "",
        start: Any = None,
        end: Any = None,
        attendees: Any = None,
        # social
        text: str = "",
        platform: str = "",
        recipients: Any = None,
        urls: Any = None,
        # tool
        intent: Optional[Dict[str, Any]] = None,
        # bio
        purpose: str = "",
        domain: str = "",
        intervention_class: str = "",
        subject_scope: str = "",
        risk_notes: str = "",
        authority_role: str = "",
        irreversible: bool = False,
        human_subjects: bool = False,
        dual_use_flag: bool = False,
        approval_voucher: Optional[str] = None,
    ) -> dict:
        """
        Gate then mutate.

        Runs the channel's require_allow / govern check. Only if decision is
        ALLOW is ``side_effect(result)`` invoked. BLOCK and REVIEW raise
        ``SendBlocked`` (``ActionDenied``) so the side effect never runs.

        Bio side_effects must be metadata / ticket mocks only — never
        sequences, protocols, or wet-lab execution.
        """
        if channel not in CHANNELS:
            raise ValueError(
                f"unknown channel {channel!r}; expected one of {sorted(CHANNELS)}"
            )
        if side_effect is None or not callable(side_effect):
            raise TypeError("side_effect must be a callable")

        if channel == "mail":
            if to is None:
                raise TypeError("mail channel requires keyword argument 'to'")
            result = await self._mail.require_allow(
                to=to,
                subject=subject,
                body=body,
                cc=cc,
                user=user,
                role=role,
                attachments=attachments,
            )
        elif channel == "calendar":
            result = await self._calendar.require_allow(
                summary=summary or subject,
                description=description or body,
                location=location,
                start=start,
                end=end,
                attendees=attendees,
                user=user,
                role=role,
            )
        elif channel == "social":
            result = await self._post.require_allow(
                text=text or body,
                platform=platform,
                recipients=recipients,
                urls=urls,
                user=user,
                role=role,
            )
        elif channel == "bio":
            if not purpose or not domain or not intervention_class:
                raise TypeError(
                    "bio channel requires keyword arguments "
                    "'purpose', 'domain', and 'intervention_class'"
                )
            result = await self._bio.require_allow(
                purpose=purpose,
                domain=domain,
                intervention_class=intervention_class,
                summary=summary or subject or body,
                subject_scope=subject_scope,
                risk_notes=risk_notes,
                authority_role=authority_role,
                irreversible=irreversible,
                human_subjects=human_subjects,
                dual_use_flag=dual_use_flag,
                user=user,
                role=role,
                approval_voucher=approval_voucher,
            )
        else:  # tool
            result = await self._check_tool(
                intent=intent,
                token=token,
                user=user,
                role=role,
            )
            if not result.get("ok"):
                raise SendBlocked(result)

        # ALLOW only reaches here. Tripwire re-check: tokens can appear after
        # startup, so refuse the side_effect if any are visible now.
        assert_agent_environment()
        se_out = await _maybe_await(side_effect(result))
        out = dict(result)
        out["channel"] = channel
        out["side_effect_result"] = se_out
        out["executed"] = True
        return out

    async def _check_tool(
        self,
        *,
        intent: Optional[Dict[str, Any]],
        token: Optional[str],
        user: str,
        role: str,
    ) -> dict:
        if intent is None:
            raise TypeError("tool channel requires keyword argument 'intent'")
        if not isinstance(intent, dict):
            raise TypeError("tool channel intent must be a dict")
        # Delegate to GovernedTool so ALLOW envelopes carry action/intent/sha.
        return await self._tool.check(
            intent=intent, token=token, user=user, role=role
        )

    def execute_sync(
        self,
        channel: str,
        *,
        side_effect: SideEffect,
        token: Optional[str] = None,
        user: str = "damien",
        role: str = "user",
        to: Any = None,
        subject: str = "",
        body: str = "",
        cc: Any = None,
        attachments: Any = None,
        summary: str = "",
        description: str = "",
        location: str = "",
        start: Any = None,
        end: Any = None,
        attendees: Any = None,
        text: str = "",
        platform: str = "",
        recipients: Any = None,
        urls: Any = None,
        intent: Optional[Dict[str, Any]] = None,
        purpose: str = "",
        domain: str = "",
        intervention_class: str = "",
        subject_scope: str = "",
        risk_notes: str = "",
        authority_role: str = "",
        irreversible: bool = False,
        human_subjects: bool = False,
        dual_use_flag: bool = False,
        approval_voucher: Optional[str] = None,
    ) -> dict:
        """Sync wrapper around ``execute``."""

        return _run_sync(
            lambda: self.execute(
                channel,
                side_effect=side_effect,
                token=token,
                user=user,
                role=role,
                to=to,
                subject=subject,
                body=body,
                cc=cc,
                attachments=attachments,
                summary=summary,
                description=description,
                location=location,
                start=start,
                end=end,
                attendees=attendees,
                text=text,
                platform=platform,
                recipients=recipients,
                urls=urls,
                intent=intent,
                purpose=purpose,
                domain=domain,
                intervention_class=intervention_class,
                subject_scope=subject_scope,
                risk_notes=risk_notes,
                authority_role=authority_role,
                irreversible=irreversible,
                human_subjects=human_subjects,
                dual_use_flag=dual_use_flag,
                approval_voucher=approval_voucher,
            )
        )


__all__ = [
    "GovernedActionBus",
    "ActionDenied",
    "SendBlocked",
    "CHANNELS",
    "PUBLIC_EXECUTE_HELPERS",
]
