import argparse
import json
import sys

from . import __version__

EXIT_OK, EXIT_FAIL, EXIT_ERROR = 0, 1, 2


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} given more than once")
        setattr(namespace, self.dest, values)


def _parser():
    ap = argparse.ArgumentParser(prog="p08-trace", description="Offline CloudTrail assumed-role attribution")
    ap.add_argument("--version", action="version", version=f"p08-trace {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyse", help="analyse explicit CloudTrail files")
    a.add_argument("--input", action="append", required=True, help="input file, repeat for more files")
    a.add_argument("--output", action=Once, required=True, help="new output directory")
    a.add_argument("--limit", action="append", default=[], help="override a limit, NAME=INT")

    e = sub.add_parser("explain", help="explain one event from an analysis")
    e.add_argument("--analysis", action=Once, required=True, help="analysis output directory")
    e.add_argument("--event", action=Once, required=True, help="eventID")

    g = sub.add_parser("generate", help="render a scenario ledger into input files and separate truth")
    g.add_argument("--scenario", action=Once, required=True)
    g.add_argument("--seed", action=Once, type=int, required=True)
    g.add_argument("--output", action=Once, required=True)

    v = sub.add_parser("evaluate", help="run the full suite and score it against the ledgers")
    v.add_argument("--suite", action=Once, required=True)
    v.add_argument("--output", action=Once, required=True)

    c = sub.add_parser("check-evidence", help="independently check a retained evaluation run")
    c.add_argument("--evidence", action=Once, required=True)
    c.add_argument("--output", action=Once, required=True)
    c.add_argument("--contract", action=Once, help="require this contract file to match the run")
    return ap


def _analyse(args):
    from .acquire import Limits
    from .analyse import analyse
    from .fsutil import FreshDir, OutputError, resolve, write_json
    from .report import render_markdown

    try:
        limits = Limits.with_overrides(args.limit)
        out = FreshDir(args.output)
    except (ValueError, OutputError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR
    inputs = [str(resolve(p)) for p in args.input]
    result = analyse(inputs, limits)
    with out as tmp:
        write_json(tmp / "analysis.json", result, compact=True)
        (tmp / "report.md").write_text(render_markdown(result), encoding="utf-8", newline="\n")
    state = result["completeness"]["state"]
    sys.stdout.write(f"{state}: {result['counts']['unique_events']} events, "
                     f"{result['counts']['credential_groups']} groups, "
                     f"{result['counts']['exact_origin_links']} exact origin links -> {out.target}\n")
    return EXIT_ERROR if state == "incomplete" else EXIT_OK


def _explain(args):
    from .fsutil import resolve
    from .report import explain

    path = resolve(args.analysis) / "analysis.json"
    try:
        analysis = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: cannot read {path}: {exc}\n")
        return EXIT_ERROR
    text = explain(analysis, args.event)
    if text is None:
        sys.stderr.write(f"error: event {args.event} is not in this analysis\n")
        return EXIT_ERROR
    sys.stdout.write(text)
    return EXIT_OK


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.command == "analyse":
            return _analyse(args)
        if args.command == "explain":
            return _explain(args)
        if args.command == "generate":
            from p08_lab.render import generate_cli
            return generate_cli(args)
        if args.command == "evaluate":
            from p08_lab.evaluate import evaluate_cli
            return evaluate_cli(args)
        from p08_check.check import check_cli
        return check_cli(args)
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
