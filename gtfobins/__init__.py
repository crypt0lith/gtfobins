__all__ = [
    "GTFOBINS",
    "GTFOBINS_URL",
    "get_cache_dir",
    "init_gtfobins",
    "lookup",
]
import json
import os
import time
import typing as tp
from collections import defaultdict
from pathlib import Path

try:
    from ._version import __version__
except ImportError:
    __version__ = "0.0.0"

GTFOBINS_URL = "https://gtfobins.org/api.json"
GTFOBINS = {}
TTL = 7 * 24 * 60 * 60


def get_cache_dir():
    try:
        d = os.environ["GTFOBINS_CACHE_DIR"]
    except KeyError:
        pass
    else:
        return Path(d)
    home = Path.home()
    if os.name == "nt":
        d = os.environ.get("LOCALAPPDATA", home / "AppData" / "Local")
    else:
        d = os.environ.get("XDG_CACHE_HOME", home / ".cache")
    return Path(d, __name__)


def init_gtfobins(
    *, cache: tp.Optional[bool] = None, cache_dir: tp.Optional[str] = None
):
    if GTFOBINS:
        return
    d = Path(cache_dir) if cache_dir is not None else get_cache_dir()
    cached = d / "api.json"
    if cache is False:
        is_stale = True
    else:
        d.mkdir(parents=True, exist_ok=True)
        is_stale = not (
            cached.exists() and (time.time() - cached.stat().st_mtime) <= TTL
        )
        if cache is None:
            cache = is_stale
    if not (is_stale or cache):
        with cached.open("r") as f:
            data = json.load(f)
    else:
        try:
            import requests

            resp = requests.get(GTFOBINS_URL)
            resp.raise_for_status()
            data = resp.json()
        except Exception:
            if cache and cached.exists():
                with cached.open("r") as f:
                    GTFOBINS.update(json.load(f))
                return
            raise

        if not isinstance(data, dict):
            err = str.format(
                "unexpected type for gtfobins api json: "
                "expected {.__name__!r}, got {.__class__.__name__!r} instead",
                dict,
                data,
            )
            raise TypeError(err)
        properties = {"functions": "executable", "contexts": "function"}
        expected_keys = properties.keys() | {"executables"}
        if data.keys() != expected_keys:
            err = str.format(
                "unexpected keys for gtfobins api json: " "expected {}, got {}",
                sorted(expected_keys),
                sorted(data),
            )
            raise ValueError(err)

        def normalize(d: dict[str, tp.Any], /):
            for k0, subject in properties.items():
                category = d[k0]
                if not isinstance(category, dict):
                    raise TypeError
                for obj in category.values():
                    desc = obj["description"]
                    if not isinstance(desc, str):
                        raise TypeError
                    desc = desc.removeprefix(f"This {subject}").lstrip()
                    if desc.startswith("can") and not desc.startswith("can be"):
                        desc = desc.removeprefix("can").lstrip()
                    words = desc.split()
                    if not words:
                        continue
                    if desc.startswith("can be"):
                        pass
                    elif not words[0].endswith(("s", "ed")):
                        words[0] += "s"
                    obj["description"] = " ".join(words).removesuffix(".")
            for obj in d["executables"].values():
                if not isinstance(obj, dict):
                    raise TypeError
                if "alias" not in obj:
                    continue
                aliased = d["executables"][obj["alias"]]
                while "alias" in aliased:
                    aliased = d["executables"][aliased["alias"]]
                obj.update(**aliased)

        normalize(data)
        if cache:
            with cached.open("w") as f:
                json.dump(data, f)
    GTFOBINS.update(data)


def lookup(
    *executables: str,
    functions: tp.Optional[set[str]] = None,
    contexts: tp.Optional[set[str]] = None,
) -> dict[str, dict[str, tp.Any]]:
    out = {}
    for name in dict.fromkeys(executables):
        try:
            obj = GTFOBINS["executables"][name]
            fn_obj = obj["functions"]
        except KeyError:
            continue
        d_fn = defaultdict(list)
        fn_keys = fn_obj.keys()
        if functions is not None:
            fn_keys &= functions
        for fn in fn_keys:
            for x in fn_obj[fn]:
                try:
                    ctx_obj = x["contexts"]
                except KeyError:
                    continue
                d_ctx = {}
                ctx_keys = ctx_obj.keys()
                if contexts is not None:
                    ctx_keys &= contexts
                for ctx in ctx_keys:
                    d_ctx[ctx] = ctx_obj[ctx]
                d_fn[fn].append(d_ctx)
        if any(d_fn.values()):
            out[name] = d_fn
    return out
