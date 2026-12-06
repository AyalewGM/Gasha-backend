"""Default-off supervisor for the dedicated shadow delivery process.

One supervised runtime per process, one poll lane and one reap lane, each
with at most one in-flight operation. The owned adapter has two connection
slots; no other adapter may be installed in this dedicated process. This
does not enforce a deployment-wide budget across multiple OS processes.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from threading import Event, Lock, Thread
from uuid import UUID

from gasha.cases.shadow_delivery_runtime import (
    MaterializerEndpoint,
    build_protected_shadow_delivery_runtime,
    build_shadow_delivery_runtime,
)
from gasha.cases.shadow_materializer_checkout import DedicatedMaterializerCheckout
from gasha.cases.shadow_worker_transport import WorkerGatewayRoute
from gasha.postgres_evaluations import AlertIntentPolicy
from gasha.security.access import TrustedPrincipal

_PROCESS_SUPERVISOR = Lock()


def _stop_observed(stop: Event, stop_requested: Callable[[], bool] | None) -> bool:
    # The signal callback records a monotonic flag before the relay can wake
    # Event waits. Both lanes must consult it at the dispatch boundary.
    return stop.is_set() or (stop_requested is not None and stop_requested())


@dataclass(frozen=True, slots=True)
class LaneProgress:
    successes: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    effects: int = 0


class ShadowDeliverySupervisor:
    """Independent supervised loops with bounded, redacted status counters.

    The trusted verifier must be thread-safe and bounded. Shutdown waits for
    in-flight calls to return; it does not cancel a database commit or assert
    a hard revocation deadline. No exception payload or credential is retained.
    """

    def __init__(self, checkout: DedicatedMaterializerCheckout) -> None:
        self._checkout = checkout
        self._status_lock = Lock()
        self._poll = LaneProgress()
        self._reap = LaneProgress()
        self._fatal_poll = False
        self._fatal_reap = False

    def progress(self) -> tuple[LaneProgress, LaneProgress]:
        with self._status_lock:
            return self._poll, self._reap

    def fatal_lanes(self) -> tuple[str, ...]:
        """Sticky, redacted health; never retain an exception or credential."""
        with self._status_lock:
            return tuple(
                lane for lane, failed in (
                    ("poll", self._fatal_poll), ("reap", self._fatal_reap),
                ) if failed
            )

    def _mark_fatal(self, *, reap: bool) -> None:
        with self._status_lock:
            if reap:
                self._fatal_reap = True
            else:
                self._fatal_poll = True

    def _record(self, *, reap: bool, failed: bool, effect: bool) -> int:
        with self._status_lock:
            old = self._reap if reap else self._poll
            streak = old.consecutive_failures + 1 if failed else 0
            new = LaneProgress(
                successes=old.successes + int(not failed),
                failures=old.failures + int(failed),
                consecutive_failures=streak,
                effects=old.effects + int(effect),
            )
            if reap:
                self._reap = new
            else:
                self._poll = new
            return streak

    def _loop(
        self, stop: Event, *, reap: bool,
        stop_requested: Callable[[], bool] | None = None,
    ) -> None:
        while not _stop_observed(stop, stop_requested):
            try:
                effect = (
                    self._checkout.reap_once() if reap
                    else self._checkout.poll_once() is not None
                )
            except Exception:  # noqa: BLE001 - supervisor boundary; record redacted failure
                streak = self._record(reap=reap, failed=True, effect=False)
                # Fixed ceiling and interruptible wait, even under persistent failure.
                delay = min(5.0, 0.1 * 2 ** min(streak - 1, 6))
            else:
                self._record(reap=reap, failed=False, effect=effect)
                delay = 0.1 if effect else 0.25
            stop.wait(delay)

    def _run_lane(
        self, stop: Event, *, reap: bool,
        stop_requested: Callable[[], bool] | None = None,
    ) -> None:
        # Contain abnormal termination at the thread boundary; even a
        # BaseException must not escape through threading.excepthook with
        # potentially sensitive exception text.
        try:
            self._loop(stop, reap=reap, stop_requested=stop_requested)
            if not _stop_observed(stop, stop_requested):
                self._mark_fatal(reap=reap)
        except BaseException:  # noqa: BLE001 - fatal boundary, no exception payload
            self._mark_fatal(reap=reap)
        finally:
            # Ordinary lane context, never the signal callback. Wake the peer
            # promptly even if the relay has not yet observed the flag.
            stop.set()

    def run(
        self, stop: Event, *, stop_requested: Callable[[], bool] | None = None,
    ) -> None:
        """Join both lanes; an optional monotonic stop flag gates new dispatch.

        The callback must be thread-safe and nonblocking. An operation that
        passed the dispatch check may drain; shutdown does not cancel it.
        """
        if not _PROCESS_SUPERVISOR.acquire(blocking=False):
            raise RuntimeError("shadow delivery supervisor already active")
        try:
            if self.fatal_lanes():
                raise RuntimeError("shadow delivery supervisor fatal lane")
            reap = Thread(
                target=self._run_lane,
                kwargs={"stop": stop, "reap": True, "stop_requested": stop_requested},
                name="shadow-reap", daemon=False,
            )
            started = False
            try:
                try:
                    reap.start()
                except Exception:  # noqa: BLE001 - redact thread startup failure
                    self._mark_fatal(reap=True)
                    raise RuntimeError("shadow delivery supervisor fatal lane") from None
                started = True
                self._run_lane(stop, reap=False, stop_requested=stop_requested)
            finally:
                stop.set()
                if started:
                    reap.join()
            if self.fatal_lanes():
                raise RuntimeError("shadow delivery supervisor fatal lane")
        finally:
            _PROCESS_SUPERVISOR.release()


def build_shadow_delivery_supervisor(
    configuration: AlertIntentPolicy,
    credential: Callable[[], TrustedPrincipal],
    *,
    endpoint: MaterializerEndpoint | None = None,
    login: str,
    schema: str,
    binding_id: UUID,
    enabled: bool = False,
) -> ShadowDeliverySupervisor | None:
    """Create the exclusive two-slot runtime, never enable from ambient settings."""
    checkout = build_shadow_delivery_runtime(
        configuration, credential, endpoint=endpoint, login=login, schema=schema,
        binding_id=binding_id, enabled=enabled, capacity=2,
    )
    return None if checkout is None else ShadowDeliverySupervisor(checkout)


def build_protected_shadow_delivery_supervisor(
    configuration: AlertIntentPolicy,
    credential: Callable[[], TrustedPrincipal],
    *,
    endpoint: MaterializerEndpoint,
    gateway_route: WorkerGatewayRoute,
    login: str,
    schema: str,
    binding_id: UUID,
    enabled: bool = False,
) -> ShadowDeliverySupervisor | None:
    """Compose both dedicated lanes through the mandatory protected route.

    Owner-installed identity and network isolation remain prerequisites.
    The direct diagnostic factory is not a fallback for this supervisor.
    """
    checkout = build_protected_shadow_delivery_runtime(
        configuration, credential, endpoint=endpoint, gateway_route=gateway_route,
        login=login, schema=schema, binding_id=binding_id, enabled=enabled, capacity=2,
    )
    return None if checkout is None else ShadowDeliverySupervisor(checkout)
