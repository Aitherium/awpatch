"""Deterministic progressive rollout state machine (canary -> bake -> ring -> prod).

Enforces:
  - Sequential stage promotion: ``canary`` -> ``bake`` -> ``ring`` -> ``prod``.
  - Pluggable health oracle callbacks (compatible with ``awlog`` error-rate delta
    metrics or HTTP health probes).
  - Configurable bake window with automatic rollback on any apply failure or
    health regression across all previously promoted stages (LIFO order).
  - Strict ``prod`` approval guard requiring explicit ``include_prod=True``,
    ``prod_approved=True``, AND non-empty ``approval_card_id`` before touching prod.
"""

from __future__ import annotations

import time
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from .core import _is_prod_target, _utc_now, check_prod_approval_guard

ROLLOUT_STAGES = ("canary", "bake", "ring", "prod")

HealthOracle = Callable[[str, Sequence[str], Dict[str, Any]], Union[bool, Dict[str, Any]]]
StageApplyFn = Callable[[str, Sequence[str], Dict[str, Any]], Dict[str, Any]]
StageRollbackFn = Callable[[str, Sequence[str], Dict[str, Any], Dict[str, Any]], Dict[str, Any]]


@dataclass(frozen=True)
class RolloutConfig:
    """Declarative configuration for a progressive rollout."""

    canary_targets: Tuple[str, ...] = ()
    ring_targets: Tuple[str, ...] = ()
    prod_targets: Tuple[str, ...] = ()
    bake_seconds: float = 0.0
    bake_checks: int = 1
    auto_rollback: bool = True
    include_prod: bool = False
    prod_approved: bool = False
    approval_card_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class StageRecord:
    """Deterministic audit record of one stage execution or rollback."""

    stage: str
    status: str
    targets: List[str]
    timestamp_utc: str
    health: Optional[Dict[str, Any]] = None
    apply_receipt: Optional[Dict[str, Any]] = None
    rollback_receipt: Optional[Dict[str, Any]] = None
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _normalize_health(raw: Union[bool, Dict[str, Any]]) -> Dict[str, Any]:
    if isinstance(raw, dict):
        healthy = bool(raw.get("healthy", raw.get("ok", False)))
        return {**raw, "healthy": healthy, "ok": healthy}
    healthy = bool(raw)
    return {"healthy": healthy, "ok": healthy}


def make_error_rate_oracle(
    metrics_fn: Callable[[str, Sequence[str]], Dict[str, Any]],
    *,
    max_error_rate_delta: float = 0.02,
    max_error_rate: Optional[float] = 0.05,
) -> HealthOracle:
    """Build a health oracle compatible with ``awlog`` error-rate delta dicts.

    ``metrics_fn(stage, targets)`` should return a dict containing either:
      - ``error_rate_delta`` (float), OR
      - ``baseline_error_rate`` and ``current_error_rate`` (floats).
    """

    def _oracle(stage: str, targets: Sequence[str], _ctx: Dict[str, Any]) -> Dict[str, Any]:
        sample = dict(metrics_fn(stage, targets) or {})
        baseline = float(sample.get("baseline_error_rate", 0.0))
        current = float(sample.get("current_error_rate", baseline))
        if "error_rate_delta" in sample and sample["error_rate_delta"] is not None:
            delta = float(sample["error_rate_delta"])
        else:
            delta = current - baseline

        reasons: List[str] = []
        if delta > max_error_rate_delta:
            reasons.append(
                f"error_rate_delta {delta:.4f} exceeded threshold {max_error_rate_delta:.4f}"
            )
        if max_error_rate is not None and current > max_error_rate:
            reasons.append(
                f"current_error_rate {current:.4f} exceeded ceiling {max_error_rate:.4f}"
            )
        healthy = len(reasons) == 0
        return {
            "healthy": healthy,
            "ok": healthy,
            "baseline_error_rate": baseline,
            "current_error_rate": current,
            "error_rate_delta": round(delta, 6),
            "max_error_rate_delta": max_error_rate_delta,
            "max_error_rate": max_error_rate,
            "reasons": reasons,
        }

    return _oracle


def make_http_health_oracle(
    url_or_fn: Union[str, Callable[[str, Sequence[str]], str]],
    *,
    expected_status: int = 200,
    timeout: float = 5.0,
    opener: Optional[Callable[..., Any]] = None,
) -> HealthOracle:
    """Build an HTTP GET healthcheck oracle for rollout stages."""

    def _oracle(stage: str, targets: Sequence[str], _ctx: Dict[str, Any]) -> Dict[str, Any]:
        url = url_or_fn(stage, targets) if callable(url_or_fn) else str(url_or_fn)
        fetch = opener or urllib.request.urlopen
        try:
            req = urllib.request.Request(url, method="GET")
            with fetch(req, timeout=timeout) as resp:
                code = int(getattr(resp, "status", 0))
                healthy = code == expected_status
                return {
                    "healthy": healthy,
                    "ok": healthy,
                    "url": url,
                    "http": code,
                    "expected_status": expected_status,
                }
        except Exception as exc:
            return {
                "healthy": False,
                "ok": False,
                "url": url,
                "error": f"{type(exc).__name__}: {exc}",
            }

    return _oracle


class RolloutEngine:
    """Pure, deterministic ``canary -> bake -> ring -> prod`` rollout state machine."""

    def __init__(
        self,
        *,
        apply_fn: StageApplyFn,
        rollback_fn: Optional[StageRollbackFn] = None,
        health_oracle: Optional[HealthOracle] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], str] = _utc_now,
    ) -> None:
        self.apply_fn = apply_fn
        self.rollback_fn = rollback_fn
        self.health_oracle = health_oracle or (lambda _s, _t, _c: {"healthy": True, "ok": True})
        self.sleep_fn = sleep_fn
        self.clock_fn = clock_fn

    def _rollback_applied(
        self,
        applied_stages: List[Tuple[str, List[str], Dict[str, Any]]],
        ctx: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        if self.rollback_fn is None:
            return results
        for stage, targets, receipt in reversed(applied_stages):
            try:
                rb_res = self.rollback_fn(stage, targets, receipt, ctx)
            except Exception as exc:
                rb_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            results.append(
                {
                    "stage": stage,
                    "targets": list(targets),
                    "ok": bool(rb_res.get("ok")),
                    "receipt": rb_res,
                    "timestamp_utc": self.clock_fn(),
                }
            )
        return results

    def run(
        self,
        config: RolloutConfig,
        *,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        ctx: Dict[str, Any] = dict(context or {})
        history: List[StageRecord] = []
        applied_stages: List[Tuple[str, List[str], Dict[str, Any]]] = []
        completed_stages: List[str] = []

        canary_targets = [t for t in config.canary_targets if str(t).strip()]
        ring_targets = [t for t in config.ring_targets if str(t).strip()]
        prod_targets = [t for t in config.prod_targets if str(t).strip()]

        if not (canary_targets or ring_targets or prod_targets):
            return {
                "ok": False,
                "status": "no_targets",
                "completed_stages": [],
                "failed_stage": "",
                "transitions": [],
                "rollbacks": [],
                "errors": ["rollout requires at least one target in canary, ring, or prod"],
            }

        def _fail_and_rollback(
            stage: str, reason: str, *, status: str = "rolled_back"
        ) -> Dict[str, Any]:
            rollbacks = (
                self._rollback_applied(applied_stages, ctx) if config.auto_rollback else []
            )
            eff_status = status if (config.auto_rollback and rollbacks) else "failed"
            return {
                "ok": False,
                "status": eff_status,
                "completed_stages": list(completed_stages),
                "failed_stage": stage,
                "transitions": [r.to_dict() for r in history],
                "rollbacks": rollbacks,
                "errors": [reason],
            }

        # Stage 1: canary
        if canary_targets:
            canary_has_prod = any(_is_prod_target(t) for t in canary_targets)
            guard = check_prod_approval_guard(
                canary_targets,
                include_prod=(config.include_prod if canary_has_prod else False),
                prod_approved=config.prod_approved,
                approval_card_id=config.approval_card_id,
            )
            if not guard["allowed"]:
                history.append(
                    StageRecord(
                        stage="canary",
                        status="awaiting_prod_approval",
                        targets=canary_targets,
                        timestamp_utc=self.clock_fn(),
                        errors=[guard["reason"]],
                    )
                )
                return {
                    "ok": False,
                    "status": "awaiting_prod_approval",
                    "completed_stages": [],
                    "failed_stage": "canary",
                    "prod_guard": guard,
                    "transitions": [r.to_dict() for r in history],
                    "rollbacks": [],
                    "errors": [guard["reason"]],
                }

            apply_res = self.apply_fn("canary", canary_targets, ctx)
            if not apply_res.get("ok"):
                err = "; ".join(apply_res.get("errors") or ["canary apply failed"])
                history.append(
                    StageRecord(
                        stage="canary",
                        status="apply_failed",
                        targets=canary_targets,
                        timestamp_utc=self.clock_fn(),
                        apply_receipt=apply_res,
                        errors=[err],
                    )
                )
                return _fail_and_rollback("canary", err)

            applied_stages.append(("canary", canary_targets, apply_res))
            health = _normalize_health(self.health_oracle("canary", canary_targets, ctx))
            if not health["healthy"]:
                err = "canary healthcheck regression detected"
                history.append(
                    StageRecord(
                        stage="canary",
                        status="health_regression",
                        targets=canary_targets,
                        timestamp_utc=self.clock_fn(),
                        health=health,
                        apply_receipt=apply_res,
                        errors=[err],
                    )
                )
                return _fail_and_rollback("canary", err)

            history.append(
                StageRecord(
                    stage="canary",
                    status="passed",
                    targets=canary_targets,
                    timestamp_utc=self.clock_fn(),
                    health=health,
                    apply_receipt=apply_res,
                )
            )
            completed_stages.append("canary")

        # Stage 2: bake
        checks = max(1, int(config.bake_checks))
        bake_targets = canary_targets or ring_targets or prod_targets
        interval = float(config.bake_seconds) / float(checks) if config.bake_seconds > 0 else 0.0
        bake_samples: List[Dict[str, Any]] = []
        for idx in range(checks):
            if interval > 0:
                self.sleep_fn(interval)
            sample = _normalize_health(
                self.health_oracle("bake", bake_targets, {**ctx, "bake_check_index": idx})
            )
            bake_samples.append(sample)
            if not sample["healthy"]:
                err = f"bake health regression at observation {idx + 1}/{checks}"
                history.append(
                    StageRecord(
                        stage="bake",
                        status="health_regression",
                        targets=bake_targets,
                        timestamp_utc=self.clock_fn(),
                        health={"healthy": False, "samples": bake_samples},
                        errors=[err],
                    )
                )
                return _fail_and_rollback("bake", err)

        history.append(
            StageRecord(
                stage="bake",
                status="passed",
                targets=bake_targets,
                timestamp_utc=self.clock_fn(),
                health={
                    "healthy": True,
                    "bake_seconds": config.bake_seconds,
                    "checks": checks,
                    "samples": bake_samples,
                },
            )
        )
        completed_stages.append("bake")

        # Stage 3: ring
        if ring_targets:
            ring_has_prod = any(_is_prod_target(t) for t in ring_targets)
            guard = check_prod_approval_guard(
                ring_targets,
                include_prod=(config.include_prod if ring_has_prod else False),
                prod_approved=config.prod_approved,
                approval_card_id=config.approval_card_id,
            )
            if not guard["allowed"]:
                history.append(
                    StageRecord(
                        stage="ring",
                        status="awaiting_prod_approval",
                        targets=ring_targets,
                        timestamp_utc=self.clock_fn(),
                        errors=[guard["reason"]],
                    )
                )
                return {
                    "ok": False,
                    "status": "awaiting_prod_approval",
                    "completed_stages": list(completed_stages),
                    "failed_stage": "ring",
                    "prod_guard": guard,
                    "transitions": [r.to_dict() for r in history],
                    "rollbacks": [],
                    "errors": [guard["reason"]],
                }

            apply_res = self.apply_fn("ring", ring_targets, ctx)
            if not apply_res.get("ok"):
                err = "; ".join(apply_res.get("errors") or ["ring apply failed"])
                history.append(
                    StageRecord(
                        stage="ring",
                        status="apply_failed",
                        targets=ring_targets,
                        timestamp_utc=self.clock_fn(),
                        apply_receipt=apply_res,
                        errors=[err],
                    )
                )
                return _fail_and_rollback("ring", err)

            applied_stages.append(("ring", ring_targets, apply_res))
            health = _normalize_health(self.health_oracle("ring", ring_targets, ctx))
            if not health["healthy"]:
                err = "ring healthcheck regression detected"
                history.append(
                    StageRecord(
                        stage="ring",
                        status="health_regression",
                        targets=ring_targets,
                        timestamp_utc=self.clock_fn(),
                        health=health,
                        apply_receipt=apply_res,
                        errors=[err],
                    )
                )
                return _fail_and_rollback("ring", err)

            history.append(
                StageRecord(
                    stage="ring",
                    status="passed",
                    targets=ring_targets,
                    timestamp_utc=self.clock_fn(),
                    health=health,
                    apply_receipt=apply_res,
                )
            )
            completed_stages.append("ring")

        # Stage 4: prod (ALWAYS approval-gated)
        if prod_targets:
            guard = check_prod_approval_guard(
                ["prod", *prod_targets],
                include_prod=config.include_prod,
                prod_approved=config.prod_approved,
                approval_card_id=config.approval_card_id,
            )
            if not guard["allowed"]:
                history.append(
                    StageRecord(
                        stage="prod",
                        status="awaiting_prod_approval",
                        targets=prod_targets,
                        timestamp_utc=self.clock_fn(),
                        errors=[guard["reason"]],
                    )
                )
                return {
                    "ok": False,
                    "status": "awaiting_prod_approval",
                    "completed_stages": list(completed_stages),
                    "failed_stage": "prod",
                    "prod_guard": guard,
                    "transitions": [r.to_dict() for r in history],
                    "rollbacks": [],
                    "errors": [guard["reason"]],
                }

            apply_res = self.apply_fn("prod", prod_targets, ctx)
            if not apply_res.get("ok"):
                err = "; ".join(apply_res.get("errors") or ["prod apply failed"])
                history.append(
                    StageRecord(
                        stage="prod",
                        status="apply_failed",
                        targets=prod_targets,
                        timestamp_utc=self.clock_fn(),
                        apply_receipt=apply_res,
                        errors=[err],
                    )
                )
                return _fail_and_rollback("prod", err)

            applied_stages.append(("prod", prod_targets, apply_res))
            health = _normalize_health(self.health_oracle("prod", prod_targets, ctx))
            if not health["healthy"]:
                err = "prod healthcheck regression detected"
                history.append(
                    StageRecord(
                        stage="prod",
                        status="health_regression",
                        targets=prod_targets,
                        timestamp_utc=self.clock_fn(),
                        health=health,
                        apply_receipt=apply_res,
                        errors=[err],
                    )
                )
                return _fail_and_rollback("prod", err)

            history.append(
                StageRecord(
                    stage="prod",
                    status="passed",
                    targets=prod_targets,
                    timestamp_utc=self.clock_fn(),
                    health=health,
                    apply_receipt=apply_res,
                )
            )
            completed_stages.append("prod")

        return {
            "ok": True,
            "status": "completed",
            "completed_stages": completed_stages,
            "failed_stage": "",
            "transitions": [r.to_dict() for r in history],
            "rollbacks": [],
            "errors": [],
        }


def execute_rollout(
    *,
    apply_fn: StageApplyFn,
    rollback_fn: Optional[StageRollbackFn] = None,
    health_oracle: Optional[HealthOracle] = None,
    canary_targets: Sequence[str] = (),
    ring_targets: Sequence[str] = (),
    prod_targets: Sequence[str] = (),
    bake_seconds: float = 0.0,
    bake_checks: int = 1,
    auto_rollback: bool = True,
    include_prod: bool = False,
    prod_approved: bool = False,
    approval_card_id: str = "",
    context: Optional[Dict[str, Any]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], str] = _utc_now,
) -> Dict[str, Any]:
    """Functional entry point for running a progressive rollout."""
    cfg = RolloutConfig(
        canary_targets=tuple(canary_targets),
        ring_targets=tuple(ring_targets),
        prod_targets=tuple(prod_targets),
        bake_seconds=bake_seconds,
        bake_checks=bake_checks,
        auto_rollback=auto_rollback,
        include_prod=include_prod,
        prod_approved=prod_approved,
        approval_card_id=approval_card_id,
    )
    engine = RolloutEngine(
        apply_fn=apply_fn,
        rollback_fn=rollback_fn,
        health_oracle=health_oracle,
        sleep_fn=sleep_fn,
        clock_fn=clock_fn,
    )
    return engine.run(cfg, context=context)
