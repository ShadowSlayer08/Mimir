"""slm.promote — persistent LLM role pins (Phase 27) + pin history (Phase 34).

The "ship it" moment for the Mimir SLM pipeline. After an operator trains
a model (via `slm.train_dpo`, or the documented GRPO recipe, or anything
else) and tags it in Ollama as e.g. `mimir-slm:20261123`, this module
PINS that tag to one or more `llm.py` roles so every `qualia.decide` call
routes to the SLM from then on, across restarts.

File: `~/.mimir/llm-pins.json`.

Phase 34 — the file now carries pin HISTORY (ARTEX RSI pattern). Every
promote / rollback snapshots the prior state so an operator can revert to
the previous pins when a freshly trained SLM regresses in evals. Schema:

    {
      "current": {
        "planner":  "mimir-slm:20261123",
        "adviser":  "mimir-slm:20261123",
        "narrator": "hauhaucs-cybersec-27b",
        "embed":    "bge-m3"
      },
      "history": [
        {"ts": "2026-11-23T12:34:00+00:00",
         "pins": {"planner": "mimir-slm:20261120", ...}},
        ...   // last 20 only
      ]
    }

Backward compatibility: the flat legacy schema
`{"planner": "...", "adviser": "..."}` still loads correctly and is
transparently migrated to the nested shape on the next save.

Resolution order in `llm.pick(role)`:
  1. MIMIR_LLM_MODEL / MIMIR_LLM_<ROLE>  (env override — temporary, wins)
  2. ~/.mimir/llm-pins.json              (operator-persistent — Phase 27)
  3. preference-order match over local_models()
  4. first local model that exists

The pin file is operator-controlled. `mimir-slm promote` writes it,
`--rollback` clears a role (or the whole file), `--show` prints it,
`--show-history` prints the history, `--rollback-last` restores the
previous pins and pops them from history.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone


_ROLES = ("planner", "narrator", "adviser", "embed")
MAX_HISTORY = 20


def _default_path():
    home = os.path.expanduser("~")
    return os.path.join(home, ".mimir", "llm-pins.json")


def _pins_path():
    return (os.environ.get("MIMIR_LLM_PINS")
            or os.environ.get("VANTAGE_LLM_PINS")
            or _default_path())


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _coerce_pin_map(raw):
    """Prune a dict down to known roles with string values."""
    if not isinstance(raw, dict):
        return {}
    return {k: str(v) for k, v in raw.items()
            if k in _ROLES and isinstance(v, str) and v.strip()}


def _load_raw(path=None):
    """Return the raw file contents, or None/{}. Does not migrate."""
    p = path or _pins_path()
    if not os.path.exists(p):
        return None
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _parse_shape(raw):
    """Return (current, history). Accepts both nested (Phase 34) and flat
    (Phase 27) schemas. Flat → history=[]. Invalid entries are dropped."""
    if not isinstance(raw, dict):
        return {}, []
    if "current" in raw and isinstance(raw.get("current"), dict):
        current = _coerce_pin_map(raw["current"])
        hist_raw = raw.get("history")
        history = []
        if isinstance(hist_raw, list):
            for entry in hist_raw:
                if not isinstance(entry, dict):
                    continue
                pins = _coerce_pin_map(entry.get("pins") or {})
                ts = entry.get("ts")
                if not isinstance(ts, str):
                    ts = ""
                # Preserve even empty-pin snapshots (they represent a
                # "cleared" moment the operator may want to rollback to).
                history.append({"ts": ts, "pins": pins,
                                "promoted_by": entry.get("promoted_by")})
        return current, history
    # Flat legacy schema — the dict IS the current pin map.
    return _coerce_pin_map(raw), []


def load_pins(path=None):
    """Return the CURRENT pin map (flat dict, backwards-compatible).
    Missing/malformed file -> empty dict."""
    raw = _load_raw(path)
    current, _ = _parse_shape(raw)
    return current


def load_full(path=None):
    """Return {current: {...}, history: [...]}.

    Phase 34 — operators and tests use this to inspect the pin history.
    """
    raw = _load_raw(path)
    current, history = _parse_shape(raw)
    return {"current": current, "history": history}


def _atomic_write(path, payload):
    """Atomic JSON write via rename."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def save_pins(pins, path=None, *, _skip_history_snapshot=False,
              _preserve_history=None, _promoted_by=None):
    """Write the pin map. Adds the prior `current` to history unless the
    incoming state is identical to it. Internal kwargs:
      * _skip_history_snapshot — skip adding to history (used by rollback-last).
      * _preserve_history      — force history to this list (used by rollback-last).
      * _promoted_by           — optional actor label stamped on the snapshot.
    """
    p = path or _pins_path()
    pruned = _coerce_pin_map(pins or {})
    if _preserve_history is not None:
        history = list(_preserve_history)
    else:
        existing = load_full(path=p)
        history = list(existing["history"])
        existing_current = existing["current"]
        if (not _skip_history_snapshot
                and existing_current
                and existing_current != pruned):
            snapshot = {"ts": _now(), "pins": existing_current}
            if _promoted_by:
                snapshot["promoted_by"] = _promoted_by
            history.append(snapshot)
            history = history[-MAX_HISTORY:]
    payload = {"current": pruned, "history": history}
    _atomic_write(p, payload)
    return pruned


def pin_for(role, path=None):
    """Return the pinned tag for `role`, or None. Used by llm.pick()."""
    pins = load_pins(path=path)
    return pins.get(role) or None


def promote(tag, roles=None, path=None, promoted_by=None):
    """Pin `tag` for the listed roles (default: planner + adviser, since
    those are the decision-heavy roles the SLM targets). Returns the full
    post-write pin map. Prior pins are snapshotted into history."""
    if not tag or not isinstance(tag, str) or not tag.strip():
        raise ValueError("tag must be a non-empty string")
    roles = tuple(roles) if roles else ("planner", "adviser")
    for r in roles:
        if r not in _ROLES:
            raise ValueError(f"unknown role {r!r}; must be in {_ROLES}")
    pins = load_pins(path=path)
    for r in roles:
        pins[r] = tag
    return save_pins(pins, path=path, _promoted_by=promoted_by)


def rollback(role=None, path=None):
    """Remove a single role's pin, or (role=None) clear the whole file.

    Phase 34 preserves the wipe-the-file semantic for `rollback(role=None)`
    so operators can nuke the pin state entirely (destructive, deliberate).
    For a REVERSIBLE undo, use `rollback_last`."""
    p = path or _pins_path()
    if role is None:
        if os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:                                        # pragma: no cover
                pass
        return {}
    if role not in _ROLES:
        raise ValueError(f"unknown role {role!r}; must be in {_ROLES}")
    pins = load_pins(path=path)
    pins.pop(role, None)
    return save_pins(pins, path=path)


def rollback_last(path=None):
    """Phase 34 — restore the previous pin state from history and pop that
    entry off the end. Returns the restored pin map, or None if there is
    no history to roll back to.

    Does NOT snapshot the current state before restoring — a rollback is
    "undo", not "another change". If the operator then re-promotes, the
    restore point will land in history as part of THAT promote's snapshot.
    """
    full = load_full(path=path)
    if not full["history"]:
        return None
    restored = full["history"][-1].get("pins") or {}
    new_history = full["history"][:-1]
    save_pins(restored, path=path,
              _skip_history_snapshot=True,
              _preserve_history=new_history)
    return restored


def show_history(path=None, limit=None):
    """Return the history list (oldest-first). `limit` keeps only the N
    most recent entries."""
    full = load_full(path=path)
    history = full["history"]
    if limit and limit > 0:
        history = history[-limit:]
    return history


def show(path=None):
    """Return a stable, printable snapshot."""
    full = load_full(path=path)
    return {"path": path or _pins_path(),
            "present": os.path.exists(path or _pins_path()),
            "pins": full["current"],
            "history_count": len(full["history"])}
