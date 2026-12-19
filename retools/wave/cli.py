"""rt -p <project> wave [--solution DIR] <command> ...: rebuilding functions as C++ by waves of agents (README.md here).
Run from the solution folder of rt vsproj; the project's settings are its rt.json "wave" (config.py).

A wave in four commands:
    prepare W --start A,B   batches, prototypes into the database, packets/, prompts/<k>.md (a writer each)
    try W K                 (a writer) every source of batch K checked, report_<k>.jsonl written
    check W                 every source from scratch, conflicts, review_packets/, prompts/review_<k>.md (a reviewer each)
    land W                  admission, proofs again, build, the project's checks, registry, names, smoke test
Its single steps and what else there is: the commands below."""
import argparse
import json
import sys

from retools.wave.checker import JOBS
from retools.wave.config import WaveConfig, WaveError, rows

JOBS_HELP = f"checks at once (default {JOBS}: three quarters of the processors)"


def commas(s):
    return [x for x in s.split(",") if x]


def parser():
    ap = argparse.ArgumentParser(prog="rt wave", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--solution", help="the solution folder (default: the current one, else rt.json wave.solution)")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="command")

    def add(name, help_, wave=True):
        p = sub.add_parser(name, help=help_, description=help_)
        if wave:
            p.add_argument("wave")
        return p

    p = add("prepare", "batches, prototypes and the writers' packets and prompts")
    p.add_argument("--start", required=True, help="vtables (--kind class: a class a writer); addresses and "
                                                 "spans A..B, A..B+C..D (--kind cohort), a writer each")
    p.add_argument("--kind", default="class", choices=("class", "cohort"))
    p.add_argument("--per-batch", type=int, default=20)
    p.add_argument("--max-bytes", type=int, help="larger functions go to large.txt, for writers of their own")
    p = add("try", "a writer's check: every source of a batch in one command, its report written")
    p.add_argument("k", type=int)
    p.add_argument("only", nargs="*", metavar="ADDR")
    p.add_argument("--budget", type=int, default=60, help="seconds one check may take")
    p = add("check", "the dispatcher's check from scratch, conflicts and the reviewers' packets and prompts")
    p.add_argument("--groups", type=int, default=4, help="reviewers")
    p.add_argument("--jobs", type=int, default=JOBS, help=JOBS_HELP)
    p.add_argument("--no-verify", action="store_true", help="verdicts.jsonl is current: no new run")
    add("land", "admit what is proven or accepted, then build, check, name and run")

    p = add("classes", "the program's classes by their vtables, with what is left to write", wave=False)
    p.add_argument("--top", type=int, default=40)
    p.add_argument("--scored", action="store_true", help="only classes whose functions read wave.score_global")
    p.add_argument("--json", action="store_true")
    p = add("batches", "the next functions to write, as batches")
    p.add_argument("--kind", default="cohort", choices=("class", "cohort", "leaf", "clean", "any"))
    p.add_argument("--start", default="0", help="addresses and spans A..B, A..B+C..D, comma-separated "
                                                    "(--kind class: vtables)")
    p.add_argument("--count", type=int, default=20, help="functions in the wave (with one start)")
    p.add_argument("--per-batch", type=int, default=10)
    p.add_argument("--min-bytes", type=int, default=12)
    p.add_argument("--max-bytes", type=int, help="default 400; class and cohort 2000")
    p = add("prototypes", "the prototypes the batches' functions get (rt abi corrected by the code)")
    p.add_argument("--apply", action="store_true", help="set them in the database")
    p = add("packets", "the writers' packets and prompts; --review: the reviewers'")
    p.add_argument("--review", type=int, metavar="GROUPS")
    p.add_argument("--only", type=commas, default=[], help="--review: these entries (a second pass after a fix)")
    p = add("class", "a class's definition from the headers", wave=False)
    p.add_argument("names", nargs="+", metavar="NAME")
    p.add_argument("--wave", help="the wave's copy of a header first")
    p = add("review-packet", "a review packet of any source of the solution, printed", wave=False)
    p.add_argument("source")
    p.add_argument("entries", nargs="*", metavar="ADDR")
    add("conflicts", "classes defined twice and addresses named twice")
    p = add("verify", "every source of the wave checked from scratch into verdicts.jsonl")
    p.add_argument("--jobs", type=int, default=JOBS, help=JOBS_HELP)
    p.add_argument("--only", type=commas, default=[], help="these entries; the other verdicts stay")
    p = add("admit", "the proven and accepted sources into src/, include/, the project and the registry")
    p.add_argument("--dry", action="store_true")
    p.add_argument("--take-headers", action="store_true", help="changed existing headers too (then: rebind)")
    p.add_argument("--force-headers", action="store_true",
                   help="with it: although include/ has changed since the wave copied them (you merged them)")
    p = add("names", "the admitted functions' C++ names into the database")
    p.add_argument("--apply", action="store_true")
    add("build", "the solution's build with a landing's repairs (pending, deep-refs)", wave=False)

    p = add("prove", "check sources against the original: ADDR SOURCE [ADDR SOURCE ...]", wave=False)
    p.add_argument("pairs", nargs="*", metavar="ADDR SOURCE")
    p.add_argument("--pairs", dest="file", help=argparse.SUPPRESS)  # prove_many's
    p.add_argument("--json", action="store_true", help="one JSON line a check")
    p.add_argument("--budget", type=int, help="seconds one check may take (default 240)")
    p = add("reprove", "the proofs whose code or database facts changed, again", wave=False)
    p.add_argument("--every", action="store_true", help="all of them, whatever changed")
    p.add_argument("--jobs", type=int, default=JOBS, help=JOBS_HELP)
    p.add_argument("--budget", type=int)
    p = add("rebind", "the proofs bound to headers that changed: bound again, checked where their code changed",
            wave=False)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--jobs", type=int, default=JOBS, help=JOBS_HELP)
    p = add("promote", "reviewed entries the checker proves now become graph_proven", wave=False)
    p.add_argument("entries", nargs="*", metavar="ADDR")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--jobs", type=int, default=JOBS, help=JOBS_HELP)

    p = add("registry", "the evidence registry: validate, summary, list", wave=False)
    p.add_argument("action", choices=("validate", "summary", "list"))
    p.add_argument("--status")
    p.add_argument("--level")
    p.add_argument("--origin")
    p.add_argument("--json", action="store_true")
    p = add("pending", "link aliases for functions whose sources still wait in a wave", wave=False)
    p.add_argument("logs", nargs="*")
    p.add_argument("--check", action="store_true", help="change nothing")
    add("deep-refs", "sort the reference check's one-level reports by the original's call tree", wave=False)
    p = add("crt-aliases", "gen/'s CRT link aliases again, nothing else", wave=False)
    p.add_argument("--check", action="store_true", help="change nothing")

    p = add("com", "interfaces: the SDK's slots into gen/; outs: [out] parameters of the COM call sites", wave=False)
    p.add_argument("what", choices=("interfaces", "outs"))
    p.add_argument("--apply", action="store_true", help="outs: write equiv_out.csv")
    p = add("callsigs", "prototypes of the indirect calls the headers' types reach", wave=False)
    p.add_argument("--wave", help="the wave's headers, sources and reports first")
    p.add_argument("--icalls", help="a saved rt icalls --all")
    p.add_argument("--sites", action="append", default=[], help="a TSV of address, interface")
    p.add_argument("--apply", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p = add("unbind", "the mechanical rewrites off the original's image: strings", wave=False)
    p.add_argument("what", choices=("strings",))
    p.add_argument("--apply", action="store_true", help="write the sources (default: only say what)")
    p = add("cost", "what the wave's agents cost, from their transcripts")
    p.add_argument("transcripts", help="the folder of the agents' .jsonl transcripts")
    return ap


def run(cfg, a):
    c = a.cmd
    if c in ("prepare", "check", "land", "build"):
        from retools.wave import flow
        if c == "prepare":
            return flow.prepare(cfg, a.wave, a.kind, a.start, a.per_batch, a.max_bytes)
        if c == "check":
            return flow.check(cfg, a.wave, a.groups, a.jobs, a.no_verify)
        return flow.land(cfg, a.wave) if c == "land" else flow.build(cfg)
    if c in ("try", "verify", "reprove", "rebind", "promote"):
        from retools.wave import checks
        if c == "try":
            return checks.try_batch(cfg, a.wave, a.k, a.only, a.budget)
        if c == "verify":
            return int(bool(checks.verify(cfg, a.wave, a.jobs, a.only)))
        if c == "promote":
            return checks.promote(cfg, a.entries, a.apply, a.jobs)
        return int(not (checks.reprove(cfg, a.jobs, a.budget, a.every) if c == "reprove"
                        else checks.rebind(cfg, a.apply, a.jobs)))
    if c == "prove":
        from retools.wave import checker
        if a.file == "-":
            pairs = checker.asked(sys.stdin)
        elif a.file:
            pairs = [(int(r["addr"], 16), r["source"]) for r in rows(a.file)]
        elif a.pairs and len(a.pairs) % 2 == 0:
            pairs = [(int(x, 16), s) for x, s in zip(a.pairs[::2], a.pairs[1::2])]
        else:
            raise WaveError("prove: an address and a source for every check")
        return checker.prove(cfg, pairs, a.budget, a.json)
    if c in ("classes", "batches"):
        from retools.wave import select
        if c == "classes":
            return select.show_classes(cfg, a.top, a.scored, a.json)
        select.batches(cfg, a.wave, a.kind, a.start, a.count, a.per_batch, a.min_bytes, a.max_bytes)
        return 0
    if c in ("packets", "class", "review-packet"):
        from retools.wave import packets
        if c == "class":
            return packets.show_classes(cfg, a.names, a.wave)
        if c == "review-packet":
            return packets.one_review(cfg, a.source, a.entries)
        if a.only and not a.review:
            raise WaveError("--only goes with --review")
        from retools.wave.checks import keys
        return packets.reviewers(cfg, a.wave, a.review, keys(a.only)) if a.review else packets.writers(cfg, a.wave)
    if c == "conflicts":
        from retools.wave import sources
        sources.show_conflicts(cfg, cfg.have_wave(a.wave))
        return 0
    if c == "admit":
        from retools.wave import admit
        return int(not admit.admit(cfg, a.wave, a.dry, a.take_headers, a.force_headers))
    if c in ("names", "prototypes"):
        from retools.wave import database
        return getattr(database, c)(cfg, a.wave, a.apply)
    if c == "registry":
        from retools.wave import registry
        return registry.run(cfg, a.action, a.status, a.level, a.origin, a.json)
    if c in ("pending", "deep-refs", "crt-aliases"):
        from retools.wave import link
        ok = link.pending(cfg, a.logs, a.check) if c == "pending" else link.deep_references(cfg) if c == "deep-refs" \
            else link.crt_aliases(cfg, a.check)
        return int(not ok)
    if c == "com":
        from retools.wave import directx
        return directx.interfaces(cfg) if a.what == "interfaces" else directx.outs(cfg, a.apply)
    if c == "unbind":
        from retools.wave import unbind
        return unbind.run(cfg, a)
    if c == "callsigs":
        from retools.wave import calltypes
        return calltypes.callsigs(cfg, a.wave, a.apply, a.icalls, a.sites, a.verbose)
    from retools.wave import cost
    return cost.report(cfg, a.wave, a.transcripts)


def main(cfg, argv, rt):
    """cfg: the project's rt.json (rt.load_project); rt: the running rt module"""
    a = parser().parse_args(argv)
    try:
        return run(WaveConfig.of(cfg, a.solution, rt), a) or 0
    except (WaveError, json.JSONDecodeError) as e:
        raise rt.RtError(f"wave {a.cmd}: {e}") from None
