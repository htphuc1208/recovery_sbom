"""Lock-time inference shared by all components of one SBOM (VERA v2).

v1 treated every component independently: its unknown resolution time t satisfies ts - t ~ Exp(mu). But the packages of
one lockfile were resolved together, so the components whose versions ARE known tell us when the others were resolved:

  window : a resolved version v picked as "newest satisfying" was the newest release of its line at resolution time
           =>  t in [pub(v), pub(next release of that line))
  floor  : an exact version must already exist                     =>  t >= pub(v)
  range  : a declared range was written when its lower bound existed =>  t >= pub(min satisfying)

Two estimators over a daily grid on [ts - HORIZON, ts]:

  shared      one lock time for the whole SBOM; every piece of evidence enters through the robust likelihood
              eps + (1 - eps) * 1[t in I]  (lockfiles are edited piecemeal, single observations can be wrong).
  population  lockfiles are updated package by package, so resolution times form a distribution G. The known
              components are interval-censored draws from G; G is estimated by EM (Turnbull's NPMLE) started at the
              exponential prior, and an unknown component is assumed to be another draw from G.
"""
from __future__ import annotations
import math
from dataclasses import dataclass
from datetime import datetime, timezone
import numpy as np

DAY = 86400.0
HORIZON_DAYS = 5 * 365


@dataclass
class Evidence:
    lo: float                 # resolution time >= lo
    hi: float | None = None   # resolution time <  hi  (None: open until the SBOM timestamp)
    kind: str = "floor"       # window | floor | range
    source: str = ""          # component the evidence comes from (for explanations)


class LockPosterior:
    """Distribution of the resolution time on a daily grid. `edges` has K+1 ascending timestamps, edges[-1] == ts."""

    def __init__(self, ts: float, edges: np.ndarray, w: np.ndarray, evidence: list[Evidence], model: str):
        self.ts, self.edges, self.w, self.model = ts, edges, w, model
        self.cum = np.concatenate([[0.0], np.cumsum(w)])
        self.cum[-1] = 1.0
        self.n_evidence = len(evidence)
        self.kinds = {k: sum(1 for e in evidence if e.kind == k) for k in ("window", "floor", "range")}

    def cdf(self, t: float) -> float:
        return float(np.interp(t, self.edges, self.cum, left=0.0, right=1.0))

    def mass(self, lo: float, hi: float) -> float:
        """P(lo <= t < hi)"""
        return max(self.cdf(hi) - self.cdf(lo), 0.0)

    def quantile(self, q: float) -> float:
        return float(np.interp(q, self.cum, self.edges))

    def summary(self) -> dict:
        k = int(np.argmax(self.w))
        d = lambda t: (self.ts - t) / DAY
        return {"model": self.model, "n_evidence": self.n_evidence, **{f"n_{k_}": v for k_, v in self.kinds.items()},
                "map_days_before_ts": d((self.edges[k] + self.edges[k + 1]) / 2),
                "median_days_before_ts": d(self.quantile(0.5)),
                "ci80_days_before_ts": [d(self.quantile(0.9)), d(self.quantile(0.1))]}

    def curve(self, step_days: int = 7, min_mass: float = 1e-4) -> list[dict]:
        """Down-sampled posterior for plotting: [{date, prob}] (prob = mass of the bucket ending at `date`)."""
        out = []
        K = len(self.w)
        for end in range(K, 0, -step_days):
            start = max(end - step_days, 0)
            p = float(self.w[start:end].sum())
            if p >= min_mass:
                out.append({"date": datetime.fromtimestamp(self.edges[end], timezone.utc).strftime("%Y-%m-%d"), "prob": p})
        return out[::-1]


def _grid(ts: float, mu_days: float, horizon_days: int):
    K = horizon_days
    edges = ts - DAY * np.arange(K, -1, -1, dtype=float)
    lam = 1.0 / (mu_days * DAY)
    prior = np.exp(-lam * (ts - edges[1:])) - np.exp(-lam * (ts - edges[:-1]))
    prior = prior / prior.sum()
    mid = (edges[:-1] + edges[1:]) / 2
    return edges, mid, prior


def _cells(mid: np.ndarray, evidence: list[Evidence]):
    """Cell index range [L, H) covered by each piece of evidence (H > L only)."""
    K = len(mid)
    L = np.array([np.searchsorted(mid, e.lo, side="left") for e in evidence], dtype=int)
    H = np.array([K if e.hi is None else np.searchsorted(mid, e.hi, side="left") for e in evidence], dtype=int)
    return L, H


def infer(ts: float, evidence: list[Evidence], mu_days: float = 120.0, model: str = "population", eps: float = 0.2,
          em_iters: int = 30, horizon_days: int = HORIZON_DAYS) -> LockPosterior:
    edges, mid, prior = _grid(ts, mu_days, horizon_days)
    K = len(mid)
    if not evidence:
        return LockPosterior(ts, edges, prior, [], model)
    L, H = _cells(mid, evidence)
    ok = H > L
    if model == "shared":
        diff = np.zeros(K + 1)
        np.add.at(diff, L[ok], 1.0)
        np.add.at(diff, H[ok], -1.0)
        n_out = len(evidence) - np.cumsum(diff)[:K]
        logp = np.log(prior + 1e-300) + n_out * math.log(min(max(eps, 1e-12), 1.0))
        w = np.exp(logp - logp.max())
        return LockPosterior(ts, edges, w / w.sum(), evidence, model)
    # population: EM for the NPMLE of interval-censored resolution times, initialised (and so smoothed) by the prior
    g = prior.copy()
    L, H = L[ok], H[ok]
    for _ in range(em_iters):
        cum = np.concatenate([[0.0], np.cumsum(g)])
        den = cum[H] - cum[L]
        use = den > 1e-12
        if not use.any():
            break
        diff = np.zeros(K + 1)
        np.add.at(diff, L[use], 1.0 / den[use])
        np.add.at(diff, H[use], -1.0 / den[use])
        g_new = g * np.cumsum(diff)[:K]
        z = g_new.sum()
        if z <= 0:
            break
        g_new /= z
        if np.abs(g_new - g).sum() < 1e-6:
            g = g_new
            break
        g = g_new
    return LockPosterior(ts, edges, g, evidence, model)


def release_window(versions: list[dict], version: str, ecosystem: str, parse_ts, cmp, is_prerelease,
                   allowed=None) -> tuple | None:
    """(pub(v), pub(next allowed release)) = the period in which the resolver would have picked `version`.
    allowed(u) -> bool: does release u satisfy the ranges that were actually imposed on this component (the
    requirements of the other components of the SBOM)? Without that knowledge the release line is used: same major
    (same minor for 0.x), i.e. what a caret range keeps a package on. Using the line when a parent in fact pins a
    narrower range makes a component look locked long ago, so `allowed` should be given whenever it is known.
    Returns (lo, None) when no newer allowed release exists, or None when `version` never was the newest."""
    line = _line(version)
    t_v = next((parse_ts(x.get("published")) for x in versions if x["version"] == version), None)
    if t_v is None or is_prerelease(version, ecosystem) or (allowed is None and line is None):
        return None
    hi = None
    for x in versions:
        u = x["version"]
        if u == version or is_prerelease(u, ecosystem):
            continue
        t_u = parse_ts(x.get("published"))
        if t_u is None or (allowed is not None and t_u <= t_v):
            continue          # with explicit ranges only later releases can end the window (cheap pre-filter)
        if allowed is None and _line(u) != line:
            continue
        if cmp(u, version) <= 0 or (allowed is not None and not allowed(u)):
            continue
        if t_u <= t_v:
            return None       # a higher release of the line already existed: v was a back-port, never "newest"
        hi = t_u if hi is None else min(hi, t_u)
    return t_v, hi


def _line(v: str):
    parts = v.lstrip("vV").split(".")
    try:
        major = int(parts[0])
    except (ValueError, IndexError):
        return None
    if major > 0 or len(parts) < 2:
        return (major,)
    try:
        return (0, int("".join(ch for ch in parts[1] if ch.isdigit()) or 0))
    except ValueError:
        return (0,)
