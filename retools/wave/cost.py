"""What a wave's agents cost, from their transcripts (rt wave cost): per agent the turns, the context, the cost and its
part that is re-reading the context, the cost per byte of original code, and what filled the context.

A transcript is Claude Code's: a .jsonl file an agent, its messages with their token usage (a session's subagents/
folder). An agent is a writer or a reviewer by the prompt its first message names or holds. The cost is in input-token
equivalents by the published price ratios: cache write 1.25, cache read 0.1, output 5."""
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from retools.wave.config import WaveError, rows

USAGE = (("input_tokens", 1), ("cache_creation_input_tokens", 1.25), ("cache_read_input_tokens", 0.1),
         ("output_tokens", 5))
KINDS = (  # what a tool call is, by its input: the first that matches
    ("checker runs", re.compile(r"\bwave\b[^\"]*\b(?:try|prove|verify)\b")),
    ("guides and prompts", re.compile(r"WRITER\.md|REVIEWER\.md|prompts/")),
    ("packets", re.compile(r"packets/|batch_\d")),
    ("database look-ups", re.compile(r"\brt(?:\.cmd)?\b|mcp__retools")),
    ("headers", re.compile(r"\.hpp|\.h\b|include/")),
    ("sources", re.compile(r"\.cpp")),
)


def kind(name, args):
    s = json.dumps(args)
    if name in ("Write", "Edit"):
        return "writing headers" if re.search(r"\.h(pp)?\"", s) else "writing sources" if ".cpp\"" in s else "writing reports"
    return next((k for k, p in KINDS if p.search(name + " " + s)), "other")


def equivalent(usage):
    return sum(w * (usage.get(k) or 0) for k, w in USAGE)


def transcript(path, wave):
    """{"role", "k", "turns", "usage": Counter, "filled": Counter} of an agent of the wave, None for another"""
    mark = re.compile(r"waves[/\\]+" + re.escape(wave) + r"[/\\]+(?:prompts[/\\]+(review_)?(\d+)\.md"
                      r"|(review_)?packets[/\\]+(\d+)_\d+\.md)")
    role, k, usage, seen, calls, filled = None, 0, Counter(), set(), {}, Counter()
    for ln in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            msg = json.loads(ln).get("message") or {}
        except (ValueError, AttributeError):
            continue
        c = msg.get("content")
        if role is None and msg.get("role") == "user":
            m = mark.search(c if isinstance(c, str) else json.dumps(c))
            if m is None:
                return None
            role, k = "reviewer" if m.group(1) or m.group(3) else "writer", int(m.group(2) or m.group(4))
        if msg.get("usage") and msg.get("id") not in seen:  # (a message is written once per content block)
            seen.add(msg.get("id"))
            usage.update({n: msg["usage"].get(n) or 0 for n, _ in USAGE})
        for b in c if isinstance(c, list) else ():
            if b.get("type") == "tool_use":
                calls[b["id"]] = kind(b["name"], b.get("input") or {})
                filled[calls[b["id"]]] += len(json.dumps(b.get("input"))) // 4
            elif b.get("type") == "tool_result":
                r = b.get("content")
                filled[calls.get(b.get("tool_use_id"), "other")] += len(r if isinstance(r, str) else json.dumps(r)) // 4
    return {"role": role, "k": k, "turns": len(seen), "usage": usage, "filled": filled} if role else None


def report(cfg, wave, folder):
    w = cfg.have_wave(wave)
    size = {int(p.stem.split("_")[1]): sum(r["size"] for r in rows(p)) for p in w.glob("batch_*.jsonl")}
    agents = [t for p in sorted(Path(folder).rglob("*.jsonl")) if (t := transcript(p, wave))]
    if not agents:
        raise WaveError(f"no transcript of wave {wave}'s agents under {folder}")
    total = sum(size.values())
    print("agent         turns  mean context       cost  per byte  re-reading")
    by_role, filled = defaultdict(float), defaultdict(Counter)
    for a in sorted(agents, key=lambda a: (a["role"] != "writer", a["k"])):
        u, cost = a["usage"], equivalent(a["usage"])
        ctx = (u["cache_creation_input_tokens"] + u["cache_read_input_tokens"]) / max(a["turns"], 1)
        own = size.get(a["k"]) if a["role"] == "writer" else None
        print(f"{a['role']:8} {a['k']:3} {a['turns']:6} {ctx / 1000:12.0f}k {cost / 1e6:9.2f}M "
              + (f"{cost / own:9.0f}" if own else f"{'':9}")
              + f" {100 * 0.1 * u['cache_read_input_tokens'] / max(cost, 1):10.0f}%")
        by_role[a["role"]] += cost
        filled[a["role"]].update(a["filled"])
    for role, cost in by_role.items():
        print(f"{role}s: {cost / 1e6:.2f}M input-token equivalents, {cost / max(total, 1):.0f} per byte of original code")
    print(f"together: {sum(by_role.values()) / max(total, 1):.0f} per byte ({total} bytes)")
    for role, c in filled.items():
        print(f"what filled the {role}s' context: " + ", ".join(
            f"{k} {100 * v / max(sum(c.values()), 1):.0f}%" for k, v in c.most_common(8)))
