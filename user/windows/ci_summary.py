#!/usr/bin/env python3
"""The Windows CI job's summary of a run-all.ps1 report (Markdown on stdout).

    python user/windows/ci_summary.py windows.json [--baseline FILE]

Lists how many programs passed and, for each one that did not exit 0, its
exit status, its last line and how long it ran. With --baseline (one program
name per line, `#` comments), every listed program must pass: a listed one
that fails is a regression of a test's expectation against Windows, printed
first, and the exit status is 1.

Then, for each program that timed out, where it was when run-all.ps1 killed
it: the last line it printed and its threads' stacks (fault.py --stacks,
in `stacks/<program>.txt` beside the report), collapsed.
"""

import json
import os
import sys

# The most lines of one program's stacks the summary shows (the file has
# them all): a hung program with many threads would otherwise crowd out
# the rest of the step summary.
STACK_LINES = 120


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    # run-all.ps1 writes UTF-8 with a byte-order mark (PowerShell 5).
    with open(argv[1], encoding="utf-8-sig") as f:
        report = json.load(f)
    baseline = []
    if "--baseline" in argv:
        with open(argv[argv.index("--baseline") + 1], encoding="utf-8") as f:
            baseline = [
                line.split("#")[0].strip()
                for line in f
                if line.split("#")[0].strip()
            ]
    results = report["results"]
    by_name = {r["program"]: r for r in results}
    passed = [r for r in results if r.get("exit") == 0]
    failed = [r for r in results if r.get("exit") != 0]

    print(f"## Test programs on {report.get('platform', 'Windows')}")
    print()
    print(f"{len(passed)} of {len(results)} exit 0.")
    print()

    regressions = [
        name for name in baseline if by_name.get(name, {}).get("exit") != 0
    ]
    if regressions:
        print(f"### {len(regressions)} that the baseline expects to pass fail")
        print()
        for name in regressions:
            r = by_name.get(name)
            if r is None:
                print(f"- `{name}`: not in the report")
            else:
                print(f"- `{name}`: exit {fmt_exit(r.get('exit'))}: {r.get('line', '')}")
        print()

    if failed:
        print("### Programs that do not exit 0")
        print()
        print("| program | exit | ms | last line |")
        print("|---|---|---|---|")
        for r in failed:
            line = r.get("line", "")
            if r.get("skipped"):
                line = f"skipped: {r['skipped']}"
            line = str(line).replace("|", "\\|")
            print(f"| `{r['program']}` | {fmt_exit(r.get('exit'))} | {r.get('ms', '')} | {line} |")

    hung = [r for r in results if str(r.get("skipped", "")).startswith("timed out")]
    if hung:
        print()
        print("### Where the programs that timed out were")
        print()
        stacks_dir = os.path.join(os.path.dirname(os.path.abspath(argv[1])), "stacks")
        for r in hung:
            last = f"last line `{r['line']}`" if r.get("line") else "printed nothing"
            where = r.get("stacks") or "no stacks in the report (a run-all.ps1 without fault.py --stacks)"
            print(f"- `{r['program']}`: {last}; {where}")
            path = os.path.join(stacks_dir, r["program"] + ".txt")
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8-sig", errors="replace") as f:
                lines = f.read().splitlines()[1:]  # the first is the summary above
            if len(lines) > STACK_LINES:
                lines = lines[:STACK_LINES] + [f"... {len(lines) - STACK_LINES} more lines in stacks/{r['program']}.txt"]
            print("  <details><summary>every thread's stack at the timeout</summary>")
            print()
            print("  ```")
            for line in lines:
                print("  " + line)
            print("  ```")
            print()
            print("  </details>")
    return 1 if regressions else 0


def fmt_exit(code):
    if code is None:
        return "none (did not run)"
    return f"0x{code & 0xFFFFFFFF:08x}"


if __name__ == "__main__":
    sys.exit(main(sys.argv))
