import os
import re
import sys
import typing as tp
from collections import defaultdict
from pathlib import Path

from . import *


def parse_args():
    import argparse

    from . import __version__

    prog_kw = {}
    if sys.argv[0].endswith(Path(__file__).name):
        from . import __name__ as prog

        prog_kw.update(prog=prog)
    top_parser = argparse.ArgumentParser(
        add_help=False,
        allow_abbrev=False,
        argument_default=argparse.SUPPRESS,
        **prog_kw,
    )
    top_parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {__version__}"
    )
    cache_group = top_parser.add_argument_group("cache options")
    env_repr = lambda s: "[env: {}={}]".format(s, os.environ.get(s, ""))
    network_disclaimer = f"requires network access to fetch {GTFOBINS_URL}"
    cache_opts = cache_group.add_mutually_exclusive_group()
    cache_opts.add_argument(
        "--refresh",
        dest="cache",
        action="store_true",
        help=f"""\
        force refresh the cached JSON if it exists.
        {network_disclaimer}""",
    )
    cache_opts.add_argument(
        "--no-cache",
        dest="cache",
        action="store_false",
        help=f"""\
        avoid reading from or writing to the cached JSON destination
        for the duration of the operation.
        {network_disclaimer}""",
    )
    cache_group.add_argument(
        "--cache-dir",
        dest="cache_dir",
        help="path to cache directory %s" % env_repr("GTFOBINS_CACHE_DIR"),
    )

    ns, rest = top_parser.parse_known_args()
    ns_vars = vars(ns).copy()
    opt_indices = slice(
        1, next((i + 1 for i, x in enumerate(sys.argv[1:]) if x == "--"), None)
    )
    if (
        set(sys.argv[opt_indices]) & {"-h", "--help"}
        and not Path(getattr(ns, "cache_dir", get_cache_dir()), "api.json").exists()
    ):
        ns_vars["cache"] = False
    init_gtfobins(**ns_vars)

    groups = {
        "functions": {
            "shell": None,
            "command": "cmd",
            "reverse-shell": "revshell",
            "bind-shell": "bind",
            "file-write": "write",
            "file-read": "read",
            "upload": None,
            "download": None,
            "library-load": None,
            "privilege-escalation": "privesc",
            "inherit": None,
        },
        "contexts": {
            "unprivileged": "low-priv",
            "sudo": None,
            "suid": None,
            "capabilities": "cap",
        },
    }
    alias_map = {
        x: (k0, xs[0])
        for k0, v0 in groups.items()
        for xs in v0.items()
        for x in xs
        if x is not None
    }
    ctx_pat = r"\[(?:(?:{0})(?:\s*,\s*(?:{0}))*)\]".format(
        "|".join(
            re.escape(x)
            for xs in groups["contexts"].items()
            for x in xs
            if x is not None
        )
    )
    fn_pat_one = r"(?:{0})(?:{1})?".format(
        "|".join(
            re.escape(x)
            for xs in groups["functions"].items()
            for x in xs
            if x is not None
        ),
        ctx_pat,
    )
    fn_pat = r"(?:{0})(?:\s*,\s*(?:{0}))*".format(fn_pat_one)

    ctx_re = re.compile(ctx_pat + "$")
    fn_one_re = re.compile(fn_pat_one)
    filter_re = re.compile(fn_pat)

    class GtfobinsFilterAction(argparse.Action):
        def __call__(self, parser, namespace, values, _=None):
            if self.nargs in (None, "?", 1):
                if self.nargs == "?" and values is None:
                    return
                values = [values]
            for v in values:
                if not isinstance(v, str):
                    err = str.format(
                        "{.__class__.__name__}: "
                        "expected type {.__name__}, "
                        "got {.__class__.__name__!r} instead",
                        self,
                        str,
                        v,
                    )
                    raise TypeError(err)
                if not filter_re.fullmatch(v):
                    return parser.error(f"invalid filter pattern: {v!r}")
                buf = []
                for expr in fn_one_re.findall(v):
                    kwds = defaultdict(set)
                    fn = expr
                    ctx = ctx_re.search(expr)
                    if ctx is not None:
                        fn = fn[: ctx.start()]
                        for x in ctx[0][1:-1].split(","):
                            group, x = alias_map[x.strip()]
                            kwds[group].add(x)
                    group, fn = alias_map[fn]
                    kwds[group].add(fn)
                    buf.append({**kwds})
                dest = getattr(namespace, self.dest, [])
                dest.extend(buf)
                setattr(namespace, self.dest, dest)

    parser = argparse.ArgumentParser(
        parents=[top_parser],
        allow_abbrev=False,
        argument_default=argparse.SUPPRESS,
        **prog_kw,
    )
    executables_group = parser.add_argument_group("executables")
    executables_opts = executables_group.add_mutually_exclusive_group()
    executables_opts.add_argument(
        dest="executables",
        nargs="*",
        metavar="BIN",
        type=os.path.basename,
        help="""\
        search for the given executable(s).
        if the given argument is pathlike,
        the basename is treated as the executable name""",
    )
    executables_opts.add_argument(
        "--all",
        dest="executables",
        action="store_const",
        const=GTFOBINS["executables"].keys(),
        help="search all available GTFOBins executables",
    )
    executables_opts.add_argument(
        "--stdin",
        dest="executables",
        action="store_const",
        const=(os.path.basename(x.rstrip()) for x in sys.stdin),
        help="read executables from stdin",
    )
    code_view_group = parser.add_argument_group("code view options")
    code_opts = code_view_group.add_mutually_exclusive_group()
    code_opts.add_argument(
        "-c",
        "--code",
        dest="show_code",
        action="store_true",
        help="show GTFOBins code for each match",
    )
    code_opts.add_argument(
        "--one-line",
        dest="show_code",
        action="store_const",
        const=-1,
        help="""\
        show GTFOBins code for each match as their oneliner equivalent.
        note:
            this option is not context-aware;
            input sent to spawned tty processes
            will be concatenated with normal shell commands""",
    )
    filters_group = parser.add_argument_group("filter options")
    filters_group.add_argument(
        "-x",
        "--expr",
        metavar="EXPR",
        dest="kwd_arr",
        action=GtfobinsFilterAction,
        help="""\
        expression like `function [ '[' context[,...] ']' ] [,...]`,
        where matches satisfy at least one permutation.
        example: `%(prog)s -x 'shell[sudo,suid],file-write' --all`""",
    )
    for groupname, members in groups.items():
        group_opts = parser.add_argument_group(f"{groupname[:-1]} filters")
        for opt, alias in members.items():
            alias = alias or opt
            group_opts.add_argument(
                f"--{alias}",
                dest="kwd_arr",
                action="append_const",
                const={groupname: {opt}},
                help=GTFOBINS[groupname][opt]["description"],
            )
    ns = parser.parse_args(rest, ns)
    for attr, default in dict(executables=[], kwd_arr=[dict.fromkeys(groups)]).items():
        if not hasattr(ns, attr):
            setattr(ns, attr, default)
    return ns


type FrozenDict[_KT: tp.Hashable, _VT: tp.Hashable] = frozenset[tuple[_KT, _VT]]
type FrozenNamespace[_VT = tp.Any] = FrozenDict[str, _VT]
type FrozenCtx = tuple[FrozenNamespace[tp.Optional[FrozenNamespace]], ...]
type SeenDict = defaultdict[str, set[FrozenNamespace[FrozenCtx]]]


def main():
    ns = parse_args()
    ns.executables = list(ns.executables)
    if not ns.executables:
        return

    @tp.overload
    def freeze[_KT, _VT](obj: dict[_KT, _VT], /) -> FrozenDict[_KT, _VT]: ...

    @tp.overload
    def freeze[_T](obj: list[_T], /) -> tuple[_T, ...]: ...

    @tp.overload
    def freeze[_T](obj: set[_T], /) -> frozenset[_T]: ...

    @tp.overload
    def freeze[_T: tp.Hashable](obj: _T, /) -> _T: ...

    def freeze(obj, /):
        if isinstance(obj, dict):
            return frozenset((k, freeze(v)) for k, v in obj.items())
        elif isinstance(obj, list):
            return tuple(map(freeze, obj))
        elif isinstance(obj, set):
            return frozenset(map(freeze, obj))
        else:
            return obj

    seen: SeenDict = defaultdict(set)
    for kwargs in ns.kwd_arr:
        for k, v in lookup(*ns.executables, **kwargs).items():
            seen[k].add(freeze(v))

    out_lines = []

    if show_code := getattr(ns, "show_code", False):
        # ex -> fn -> code -> [*ctx]
        out = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
        for ex, scope in seen.items():
            fn_obj = GTFOBINS["executables"][ex]["functions"]
            flattened = (
                (fn, dict(d or {}).get("code", fn_code), x)
                for info in scope
                for fn, ctx_info in info
                for fn_code, ctx in zip(
                    (fn_d["code"] for fn_d in fn_obj[fn]),
                    ctx_info,
                    strict=True,
                )
                for x, d in ctx
            )
            for fn, code, x in flattened:
                out[ex][fn][code].append(x)

        def gen():
            for ex in sorted(out):
                yield ex, sorted(
                    (fn, sorted(contexts), code)
                    for fn, ctx_dct in out[ex].items()
                    for code, contexts in ctx_dct.items()
                )

        if show_code == -1:
            import shlex

            heredoc_re = re.compile(r"(^[^\n]+?)\s*<<EOF\n(.+?)^EOF\n", re.M | re.S)

            def sub_heredoc(m: re.Match[str], /) -> str:
                cmd, stdin = m.groups()
                if cmd.startswith("cat"):
                    cmd = cmd.removeprefix("cat").lstrip()
                else:
                    cmd = f"| {cmd}"
                argv = ["printf", r"%s\n", *stdin.splitlines()]
                cmd = " ".join([shlex.join(argv).replace('"\'"', r"\'"), cmd])
                return cmd

            for ex, out_items in gen():
                for fn, contexts, code in out_items:
                    code = heredoc_re.sub(sub_heredoc, code)
                    code = "; ".join(filter(None, code.splitlines()))
                    ctx = ",".join(contexts)
                    out_lines.append(f"{ex}:{fn}[{ctx}]\t{code}")
        else:
            indent = ("\xa0" * 4).__add__
            for ex, out_items in gen():
                out_lines.append(ex)
                for fn, contexts, code in out_items:
                    out_lines.append(f"└──\xa0{fn}[%s]" % ",".join(contexts))
                    out_lines.extend(map(indent, code.splitlines()))
    else:
        for ex, scope in seen.items():
            buf = []
            for info in scope:
                for fn, ctx_info in info:
                    contexts = set(x[0] for xs in ctx_info for x in xs)
                    if not contexts:
                        continue
                    buf.append("{}[{}]".format(fn, ",".join(sorted(contexts))))
            if buf:
                buf.sort()
                out_lines.append("{}\t{}".format(ex, ",".join(buf)))
        out_lines.sort(key=lambda s: s.split("\t", 1))
    sys.stdout.writelines(f"{line}\n" for line in out_lines)


if __name__ == "__main__":
    import signal

    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    sys.exit(main())
