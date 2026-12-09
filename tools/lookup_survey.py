"""Dynamic-import survey: what a run looked up with GetProcAddress, read
off the `looked up` rows of a scenario's missing-features ledger. An
import table names none of them, so this is to a run what
tools/import_survey.py is to a PE file: which modules a program asked
for exports in, which names it asked for, which were found and which
were not, grouped by the module that asked.

kernel32's GetProcAddress records every lookup -- found or not -- as
`<dll>!<export>(looked up by <module>)`, `: not found` at the end and the
loader's NTSTATUS as the detail when nothing was handed back
(docs/OBSERVABILITY.md "Missing-features ledger"; `getprocaddress_test`).
Beside a lookup that found nothing the loader leaves a gap row of its
own, `missing export` (the DLL has not got the name) or `stub refused`
(the export table carries it and only the body is unwritten), and this
report labels the not-found lookups with it: the three ask for different
work. A gap row with no lookup row of its own is listed separately --
that is a lookup made through ntdll's LdrGetProcedureAddress rather than
GetProcAddress, or a log from before the lookup rows existed, and the
module that asked is not recorded for it.

The input is the serial log of a scenario (`target/<profile>/test-<scenario>.serial.log`,
`target/failed/<scenario>.log`), or any file holding its `ledger:` lines.

usage: python3 -I tools/lookup_survey.py <log>...
       python3 -I tools/lookup_survey.py --names <log>...   (also every name found)
(docs/WORKFLOW.md "API coverage")
"""
import json, os, re, sys
from collections import defaultdict

# `<dll>!<export>(looked up by <module>)`, with `: not found` when the
# lookup was answered with nothing. A DLL name holds no `!`, and the
# caller is the last parenthesis of the row.
ROW = re.compile(r"^(?P<dll>[^!]+)!(?P<name>.*)\(looked up by (?P<caller>[^()]*)\)"
                 r"(?P<miss>: not found)?$")
# A gap row the loader leaves: the same `<dll>!<export>` without a
# caller. `missing import` rows (`(imported by <module>)`) are the
# loader's static binding and not a lookup, so they are left out.
GAP = re.compile(r"^(?P<dll>[^!]+)!(?P<name>[^()]*)$")
GAP_KINDS = {"missing export": "absent", "stub refused": "stub"}


class Survey:
    """One run's lookups: counts, and the names behind them."""

    def __init__(self):
        # (caller, dll, name) -> [hits, found, status]
        self.rows = {}
        # (dll, name) -> "absent" | "stub", from the loader's gap rows
        self.gaps = {}
        # Rows the ledger cut at its 160 bytes, which name no caller.
        self.truncated = 0

    def add_line(self, line):
        at = line.find("ledger: {")
        if at < 0:
            return
        try:
            row = json.loads(line[at + len("ledger: "):].strip())
        except ValueError:
            return
        service, what = row.get("service", ""), row.get("what", "")
        if what in GAP_KINDS:
            m = GAP.match(service)
            if m:
                self.gaps[(m.group("dll").lower(), m.group("name"))] = GAP_KINDS[what]
            return
        if what != "looked up":
            return
        m = ROW.match(service)
        if not m:
            self.truncated += 1
            return
        key = (m.group("caller").lower(), m.group("dll").lower(), m.group("name"))
        hits, found = row.get("hits", 1), m.group("miss") is None
        at = self.rows.setdefault(key, [0, found, row.get("detail", 0)])
        at[0] += hits

    def read(self, path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                self.add_line(line)
        return self

    def kind(self, dll, name):
        """What a lookup that found nothing asks for: the DLL has not got
        the name (`absent`), or it has and the body is unwritten
        (`stub`), or the loader left no row to say (`?`)."""
        return self.gaps.get((dll, name), "?")

    def names(self):
        """{(dll, name): found} over every caller: the run's dynamic
        imports, as import_survey.py's (dll, symbol) pairs."""
        out = {}
        for (_, dll, name), (_, found, _) in self.rows.items():
            out[(dll, name)] = out.get((dll, name), False) or found
        return out

    def orphan_gaps(self):
        """Gap rows with no lookup row: asked through ntdll's loader
        directly, or a log older than the lookup rows."""
        asked = {(dll, name) for (_, dll, name) in self.rows}
        return {k: v for k, v in self.gaps.items() if k not in asked}


def report(survey, label, with_names):
    rows = survey.rows
    found = sum(1 for v in rows.values() if v[1])
    callers = {c for c, _, _ in rows}
    modules = {d for _, d, _ in rows}
    print(f"== {label}: {len(rows)} lookups ({found} found, {len(rows) - found} not) "
          f"in {len(modules)} modules by {len(callers)} callers")
    if survey.truncated:
        print(f"  !! {survey.truncated} rows the ledger cut: no caller in them")

    per_caller = defaultdict(lambda: defaultdict(list))
    for (caller, dll, name), (hits, ok, _) in rows.items():
        per_caller[caller][dll].append((hits, name, ok))
    print("-- by the module that asked")
    for caller, dlls in sorted(per_caller.items(), key=lambda kv: -sum(len(v) for v in kv[1].values())):
        total = sum(len(v) for v in dlls.values())
        miss = sum(1 for v in dlls.values() for e in v if not e[2])
        print(f"  {caller} ({total} lookups, {miss} not found) in {len(dlls)} modules:")
        for dll, entries in sorted(dlls.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            entries.sort(key=lambda e: (-e[0], e[1]))
            shown = [f"{n}{'' if ok else '*'}[{h}]" for h, n, ok in entries] if with_names \
                else [f"{n}*" for _, n, ok in entries if not ok]
            print(f"    {dll} ({len(entries)}): " + " ".join(shown))

    per_dll = defaultdict(list)
    for (caller, dll, name), (hits, ok, _) in rows.items():
        if not ok:
            per_dll[dll].append((hits, name, caller))
    print("-- not found, per module (`*` above marks them; the work each asks for)")
    for dll, entries in sorted(per_dll.items(), key=lambda kv: -len(kv[1])):
        by_kind = defaultdict(list)
        for hits, name, _ in sorted(set(entries), key=lambda e: (-e[0], e[1])):
            by_kind[survey.kind(dll, name)].append(f"{name}[{hits}]")
        parts = "; ".join(f"{k}: {' '.join(v)}" for k, v in sorted(by_kind.items()))
        print(f"  {dll} ({len(entries)}): {parts}")

    orphans = survey.orphan_gaps()
    if orphans:
        per = defaultdict(list)
        for (dll, name), kind in orphans.items():
            per[dll].append(f"{name}[{kind}]")
        print("-- the loader's gap rows with no lookup row (no caller recorded: "
              "asked through LdrGetProcedureAddress, or an older log)")
        for dll, names in sorted(per.items(), key=lambda kv: -len(kv[1])):
            print(f"  {dll} ({len(names)}): " + " ".join(sorted(names)))


def main():
    args = sys.argv[1:]
    with_names = "--names" in args
    logs = [a for a in args if a != "--names"]
    if not logs:
        sys.exit(__doc__)
    for log in logs:
        report(Survey().read(log), os.path.basename(log), with_names)


if __name__ == "__main__":
    main()
