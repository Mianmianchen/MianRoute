#!/usr/bin/env python3
"""Build native Quantumult X (.list) rule sets from MianRoute's synchronized Egern rule sets.

Uses only the Python standard library so it works reliably both locally and in CI.
"""
import argparse
import hashlib
import itertools
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
ASN_RE = re.compile(r"^(?:AS)?([1-9][0-9]*)$")

# Narrow Apple APNs push CIDR ranges (Apple HT203609) used in MianRoute.
# Note: 17.0.0.0/8 is intentionally NOT added because Quantumult X cannot gate it on TCP port 5223;
# bare IP connections to 17.0.0.0/8 outside these 5 ranges fall through to final (兜底 -> 代理节点).
APNS_NARROW_CIDRS = (
    "17.249.0.0/16",
    "17.252.0.0/16",
    "17.57.144.0/22",
    "17.188.128.0/18",
    "17.188.20.0/23",
)

# Placeholder policy column in native Quantumult X .list files; templates/quantumultx.conf
# overrides it per subscription via force-policy=...
PLACEHOLDER_POLICY = "MianRoute"

# Maximum number of expanded rules per finite domain regex (covers e.g. awsdns-cn-[0-9][0-9].(4 TLDs)=400).
MAX_REGEX_EXPANSION = 400

# Targeted HOST-WILDCARD conversions for Epic Games Tencent Cloud COS CDN regexes in foreign-proxy
# (otherwise shadowed by myqcloud.com in cn-general). Tencent Cloud COS bucket suffixes are numeric AppIDs.
TARGETED_WILDCARD_REGEXES: dict[str, list[tuple[str, str]]] = {
    r"^cdn\d-epicgames-\d+\.file\.myqcloud\.com$": [
        ("HOST-WILDCARD", f"cdn{d}-epicgames-?*.file.myqcloud.com") for d in range(10)
    ],
    r"^epicgames-download\d-\d+\.file\.myqcloud\.com$": [
        ("HOST-WILDCARD", f"epicgames-download{d}-?*.file.myqcloud.com") for d in range(10)
    ],
}

# Explicitly reviewed subdomain-only (.+\.) regexes allowed to widen to O(1) HOST-SUFFIX.
# These are Amazon Route 53 authoritative nameserver zones (only ns-*.awsdns-* hostnames
# carry DNS service; apex domains have no user-facing web services). Restricting widening
# to an explicit allowlist prevents future upstream subonly regexes from accidentally
# matching normal apex domains.
WIDENED_SUBONLY_TO_SUFFIX_REGEXES: frozenset[str] = frozenset({
    r".+\.awsdns-[0-9][0-9]\.(co\.uk|com|net|org)$",
    r".+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$",
    r".+\.awsdns-cn-[0-9][a-e0-9]\.cn$",
})

DIRECT_FILES = (
    "ads",
    "lan",
    "proxy-priority",
    "cn-services",
    "foreign-proxy",
    "apple-direct",
    "apple-proxy",
    "foreign-general",
    "cn-general",
)

# Matches ^(.+\.)*example\.com$ -> HOST-SUFFIX,example.com
SUFFIX_REGEX_RE = re.compile(r"^\^\(\.\+\\\.\)\*([a-zA-Z0-9_-]+(?:\\\.[a-zA-Z0-9_-]+)+)\$$")


def load_egern_yaml(path: pathlib.Path) -> dict:
    """Parse MianRoute's simple flat YAML mappings without third-party dependencies."""
    data: dict = {}
    current_key = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not raw.startswith(" ") and not raw.startswith("-") and ":" in raw:
            key, rest = raw.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            if not rest:
                data[key] = []
                current_key = key
            else:
                if rest == "true":
                    data[key] = True
                elif rest == "false":
                    data[key] = False
                else:
                    data[key] = rest.strip("'\"")
                current_key = None
        elif line.startswith("- ") and current_key is not None:
            val = line[2:].strip()
            if (val.startswith("'") and val.endswith("'")) or (
                val.startswith('"') and val.endswith('"')
            ):
                val = val[1:-1]
            data[current_key].append(val)
        else:
            raise ValueError(f"Unsupported YAML line in {path}: {raw!r}")
    return data


def parents(host: str) -> list[str]:
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


def matches_rule_set(host: str, rule_set: dict) -> bool:
    if host in rule_set["_exact"]:
        return True
    suffixes = rule_set["_suffix"]
    return any(p in suffixes for p in parents(host))


def build_index(rule_set: dict) -> dict:
    return {
        "_exact": set(rule_set.get("domain_set", [])),
        "_suffix": set(rule_set.get("domain_suffix_set", [])),
    }


def classify_ad_exception(host: str, indices: dict) -> str:
    """Resolve the exact Quantumult X exception bucket matching MianRoute's main pipeline.

    Returns one of: 'cn' (中国大陆), 'priority' (代理节点), or 'proxy' (国外网站).
    """
    if matches_rule_set(host, indices["lan"]):
        return "cn"
    if matches_rule_set(host, indices["proxy-priority"]):
        return "priority"
    if matches_rule_set(host, indices["cn-services"]):
        return "cn"
    if matches_rule_set(host, indices["foreign-proxy"]):
        return "priority"
    if matches_rule_set(host, indices["apple-direct"]):
        return "cn"
    if matches_rule_set(host, indices["apple-proxy"]):
        return "proxy"
    if matches_rule_set(host, indices["foreign-general"]):
        return "proxy"
    if matches_rule_set(host, indices["cn-general"]) or host == "cn" or host.endswith(".cn"):
        return "cn"
    if host == "tw" or host.endswith(".tw"):
        return "proxy"
    return "proxy"


def regex_to_qx_rules(pattern: str, max_expand: int = MAX_REGEX_EXPANSION) -> tuple[list[tuple[str, str]] | None, str]:
    """Convert domain regexes into Quantumult X rules.

    Returns (rules, mode) where mode is:
    - 'exact': 100% semantically equivalent conversion into HOST / HOST-SUFFIX / HOST-WILDCARD
    - 'widened_suffix': explicitly allowlisted Route 53 subonly regex widened to HOST-SUFFIX
    - 'targeted_wildcard': explicitly reviewed Tencent Cloud COS Epic Games wildcard conversion
    - 'skipped': unbounded or non-convertible regex
    """
    if pattern in TARGETED_WILDCARD_REGEXES:
        return TARGETED_WILDCARD_REGEXES[pattern], "targeted_wildcard"

    m = SUFFIX_REGEX_RE.fullmatch(pattern)
    if m:
        return [("HOST-SUFFIX", m.group(1).replace("\\.", ".").lower())], "exact"

    if not pattern.endswith("$"):
        return None, "skipped"
    body = pattern[:-1]

    if body.startswith("(?:^|\\.)"):
        mode = "suffix"
        body = body[len("(?:^|\\.)"):]
    elif body.startswith("(^|\\.)"):
        mode = "suffix"
        body = body[len("(^|\\.)"):]
    elif body.startswith("^"):
        mode = "exact"
        body = body[1:]
    elif body.startswith(".+\\."):
        mode = "subonly"
        body = body[len(".+\\."):]
    else:
        return None, "skipped"

    def parse_seq(s: str, pos: int, stop_chars: str = "") -> tuple[list[str] | None, int]:
        acc = [""]
        n = len(s)
        while pos < n and s[pos] not in stop_chars:
            ch = s[pos]
            if ch == "\\":
                if pos + 1 >= n:
                    return None, pos
                nxt = s[pos + 1]
                if nxt in (".", "-"):
                    atom = [nxt]
                elif nxt == "d":
                    atom = list("0123456789")
                else:
                    return None, pos
                pos += 2
            elif ch == "[":
                end = s.find("]", pos + 1)
                if end == -1:
                    return None, pos
                inner = s[pos + 1:end]
                if not inner or inner.startswith("^"):
                    return None, pos
                chars: list[str] = []
                j = 0
                while j < len(inner):
                    if j + 2 < len(inner) and inner[j + 1] == "-":
                        c1, c2 = inner[j], inner[j + 2]
                        if ord(c1) > ord(c2):
                            return None, pos
                        chars.extend(chr(c) for c in range(ord(c1), ord(c2) + 1))
                        j += 3
                    else:
                        chars.append(inner[j])
                        j += 1
                atom = sorted(set(c.lower() for c in chars))
                pos = end + 1
            elif ch == "(":
                pos += 1
                if s[pos:pos + 2] == "?:":
                    pos += 2
                alts: list[str] = []
                while True:
                    sub, pos = parse_seq(s, pos, "|)")
                    if sub is None:
                        return None, pos
                    alts.extend(sub)
                    if len(alts) > max_expand or pos >= n:
                        return None, pos
                    if s[pos] == "|":
                        pos += 1
                    elif s[pos] == ")":
                        pos += 1
                        break
                    else:
                        return None, pos
                atom = alts
            elif ch == ".":
                if pos + 1 < n and s[pos + 1] == "*":
                    atom = ["*"]
                    pos += 2
                elif pos + 1 < n and s[pos + 1] == "+":
                    atom = ["?*"]
                    pos += 2
                else:
                    return None, pos
            elif ch.isalnum() or ch in ("-", "_"):
                atom = [ch.lower()]
                pos += 1
            else:
                return None, pos

            # Optional bounded quantifier on atom: ?, {m}, {m,n}
            if pos < n and s[pos] == "?":
                atom = [""] + atom
                pos += 1
            elif pos < n and s[pos] == "{":
                end = s.find("}", pos + 1)
                if end == -1:
                    return None, pos
                q = s[pos + 1:end]
                if "," in q:
                    lo_s, hi_s = q.split(",", 1)
                    if not lo_s.isdigit() or not hi_s.isdigit():
                        return None, pos
                    lo, hi = int(lo_s), int(hi_s)
                elif q.isdigit():
                    lo = hi = int(q)
                else:
                    return None, pos
                if hi > 4 or lo > hi:
                    return None, pos
                expanded_q: list[str] = []
                for k in range(lo, hi + 1):
                    if k == 0:
                        expanded_q.append("")
                    else:
                        if len(atom) ** k > max_expand:
                            return None, pos
                        expanded_q.extend("".join(p) for p in itertools.product(atom, repeat=k))
                        if len(expanded_q) > max_expand:
                            return None, pos
                atom = expanded_q
                pos = end + 1
            elif pos < n and s[pos] in ("*", "+"):
                return None, pos

            if len(acc) * len(atom) > max_expand:
                return None, pos
            acc = [a + b for a in acc for b in atom]
        return acc, pos

    expanded, end_pos = parse_seq(body, 0)
    if expanded is None or end_pos != len(body):
        return None, "skipped"

    rules: list[tuple[str, str]] = []
    widened_suffix = False
    for item in sorted(set(expanded)):
        if not item:
            return None, "skipped"
        has_glob = "*" in item or "?" in item
        if mode == "subonly":
            if not has_glob and pattern in WIDENED_SUBONLY_TO_SUFFIX_REGEXES:
                # Reviewed Route 53 awsdns-* zones: prefer O(1) HOST-SUFFIX over O(N) HOST-WILDCARD.
                rules.append(("HOST-SUFFIX", item))
                widened_suffix = True
            else:
                rules.append(("HOST-WILDCARD", f"?*.{item}"))
        elif mode == "suffix":
            if has_glob:
                rules.append(("HOST-WILDCARD", item))
                rules.append(("HOST-WILDCARD", f"*.{item}"))
            else:
                rules.append(("HOST-SUFFIX", item))
        else:
            rules.append(("HOST-WILDCARD" if has_glob else "HOST", item))
    return rules, ("widened_suffix" if widened_suffix else "exact")


def extract_static_suffix(wildcard: str) -> str:
    """Extract the rightmost wildcard-free domain suffix for bucket classification."""
    labels = wildcard.split(".")
    kept: list[str] = []
    for label in reversed(labels):
        if "*" in label or "?" in label:
            break
        kept.append(label)
    return ".".join(reversed(kept))


def format_qx_rules(name: str, data: dict) -> tuple[list[str], dict, int, int, int, int]:
    """Convert an Egern rule set dict into QX 3-column .list lines + stats."""
    lines: list[str] = []
    counts: dict[str, int] = {}
    seen: set[str] = set()
    suffix_set: set[str] = set()

    def covered_by_suffix(domain: str) -> bool:
        return bool(domain) and any(p in suffix_set for p in parents(domain.lower()))

    def emit(rule_type: str, value: str) -> None:
        if rule_type == "HOST-WILDCARD":
            # Drop redundant HOST-WILDCARD already covered by an O(1) HOST-SUFFIX in the same file.
            static_tail = extract_static_suffix(value)
            if covered_by_suffix(static_tail):
                return
        entry = f"{rule_type},{value},{PLACEHOLDER_POLICY}"
        if entry in seen:
            return
        seen.add(entry)
        if rule_type == "HOST-SUFFIX":
            suffix_set.add(value.lower())
        lines.append(entry)
        counts[rule_type] = counts.get(rule_type, 0) + 1

    for val in data.get("domain_suffix_set", []):
        emit("HOST-SUFFIX", val)
    for val in data.get("domain_set", []):
        emit("HOST", val)
    for val in data.get("domain_keyword_set", []):
        emit("HOST-KEYWORD", val)
    for val in data.get("host_wildcard_set", []):
        emit("HOST-WILDCARD", val)

    exact_regex = 0
    widened_suffix_regex = 0
    targeted_wildcard_regex = 0
    skipped_regex = 0
    for pattern in data.get("domain_regex_set", []):
        translated, mode = regex_to_qx_rules(pattern)
        if translated is None:
            skipped_regex += 1
            continue
        if mode == "exact":
            exact_regex += 1
        elif mode == "widened_suffix":
            widened_suffix_regex += 1
        else:
            targeted_wildcard_regex += 1
        for rule_type, val in translated:
            emit(rule_type, val)

    for val in data.get("ip_cidr_set", []):
        rule_type = "IP6-CIDR" if ":" in val else "IP-CIDR"
        emit(rule_type, val)
    for val in data.get("asn_set", []):
        m = ASN_RE.fullmatch(val)
        if not m:
            raise ValueError(f"Invalid ASN entry in {name}: {val!r}")
        emit("IP-ASN", m.group(1))

    if name == "apple-proxy":
        for cidr in APNS_NARROW_CIDRS:
            emit("IP-CIDR", cidr)
    elif name == "foreign-general":
        emit("HOST-SUFFIX", "tw")
    elif name == "cn-general":
        emit("HOST-SUFFIX", "cn")
        emit("GEOIP", "CN")

    return lines, counts, exact_regex, widened_suffix_regex, targeted_wildcard_regex, skipped_regex


def write_list(out_dir: pathlib.Path, name: str, header: str, lines: list[str]) -> pathlib.Path:
    target = out_dir / f"{name}.list"
    content = header + ("\n".join(lines) + "\n" if lines else "")
    target.write_bytes(content.encode("utf-8"))
    return target


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Build native Quantumult X rule sets for MianRoute.")
    parser.add_argument(
        "--egern-dir",
        default=str(ROOT / "egern" / "rules"),
        help="Path to egern/rules directory (default: egern/rules)",
    )
    parser.add_argument(
        "--output",
        default=str(ROOT / "quantumultx" / "rules"),
        help="Output directory for Quantumult X .list files (default: quantumultx/rules)",
    )
    args = parser.parse_args()

    egern_dir = pathlib.Path(args.egern_dir)
    out_dir = pathlib.Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)

    loaded = {
        p.stem: load_egern_yaml(p)
        for p in sorted(egern_dir.glob("*.yaml"))
    }
    required = set(DIRECT_FILES) | {"ads-exceptions"}
    missing = required - set(loaded)
    if missing:
        raise FileNotFoundError(f"Missing Egern rule sources: {sorted(missing)}")

    indices = {
        name: build_index(loaded[name])
        for name in (
            "lan",
            "proxy-priority",
            "cn-services",
            "foreign-proxy",
            "apple-direct",
            "apple-proxy",
            "foreign-general",
            "cn-general",
        )
    }

    manifest_files: dict[str, dict] = {}
    exact_regex_by_file: dict[str, int] = {}
    widened_suffix_by_file: dict[str, int] = {}
    targeted_wildcard_by_file: dict[str, int] = {}
    skipped_regex_by_file: dict[str, int] = {}
    output_paths: dict[str, pathlib.Path] = {}

    # 1. Split ads-exceptions by resolved MianRoute policy group (since Quantumult X
    #    cannot combine remote rule sets with AND/NOT). Glob-equivalent regexes are
    #    losslessly translated to HOST-WILDCARD.
    ex_data = loaded["ads-exceptions"]
    ex_buckets: dict[str, dict[str, list[str]]] = {
        "ads-exceptions-cn": {"domain_suffix_set": [], "domain_set": [], "host_wildcard_set": []},
        "ads-exceptions-priority": {"domain_suffix_set": [], "domain_set": [], "host_wildcard_set": []},
        "ads-exceptions-proxy": {"domain_suffix_set": [], "domain_set": [], "host_wildcard_set": []},
    }
    for key in ("domain_suffix_set", "domain_set"):
        for host in ex_data.get(key, []):
            bucket = "ads-exceptions-" + classify_ad_exception(host, indices)
            ex_buckets[bucket][key].append(host)

    ex_regex_exact = 0
    ex_regex_skipped = 0
    for pattern in ex_data.get("domain_regex_set", []):
        translated, ex_mode = regex_to_qx_rules(pattern)
        if translated is None:
            ex_regex_skipped += 1
            continue
        if ex_mode != "exact":
            raise ValueError(f"Unexpected non-exact conversion for ad exception regex: {pattern!r}")
        ex_regex_exact += 1
        base = extract_static_suffix(translated[0][1])
        bucket = "ads-exceptions-" + classify_ad_exception(base, indices)
        for rule_type, val in translated:
            if rule_type == "HOST-WILDCARD":
                ex_buckets[bucket]["host_wildcard_set"].append(val)
            elif rule_type == "HOST-SUFFIX":
                ex_buckets[bucket]["domain_suffix_set"].append(val)
            elif rule_type == "HOST":
                ex_buckets[bucket]["domain_set"].append(val)

    if ex_regex_exact:
        exact_regex_by_file["ads-exceptions"] = ex_regex_exact
    if ex_regex_skipped:
        skipped_regex_by_file["ads-exceptions"] = ex_regex_skipped

    ad_header = "# MianRoute public advertising rules for Quantumult X. Generated from egern/rules.\n"
    std_header = "# MianRoute Quantumult X native rule set; generated, no credentials.\n"

    for name, bucket_data in ex_buckets.items():
        lines, counts, _, _, _, _ = format_qx_rules(name, bucket_data)
        output_paths[name] = write_list(out_dir, name, ad_header, lines)
        manifest_files[name] = counts

    # 2. Convert all standard rule files.
    for name in DIRECT_FILES:
        lines, counts, exact_regex, widened_suffix, targeted_wc, skipped_regex = format_qx_rules(name, loaded[name])
        header = ad_header if name == "ads" else std_header
        output_paths[name] = write_list(out_dir, name, header, lines)
        manifest_files[name] = counts
        if exact_regex:
            exact_regex_by_file[name] = exact_regex
        if widened_suffix:
            widened_suffix_by_file[name] = widened_suffix
        if targeted_wc:
            targeted_wildcard_by_file[name] = targeted_wc
        if skipped_regex:
            skipped_regex_by_file[name] = skipped_regex

    egern_manifest_path = egern_dir.parent / "BUILD-MANIFEST.json"
    egern_manifest = (
        json.loads(egern_manifest_path.read_text(encoding="utf-8"))
        if egern_manifest_path.is_file()
        else {}
    )

    manifest = {
        "format": "Quantumult X native filter list (.list)",
        "target_version": "Quantumult X 1.9.0+",
        "validation": "Static syntax and routing-order checks only, not Quantumult X runtime/device validation",
        "geosite_sha256": egern_manifest.get("geosite_sha256"),
        "geosite_source": egern_manifest.get("geosite_source"),
        "policy_name_note": (
            "Quantumult X reserves direct, reject, and proxy as built-in policies. "
            "templates/quantumultx.conf names the primary proxy selector '代理节点' to avoid collision."
        ),
        "apns_note": (
            "Quantumult X has no PROTOCOL/DST-PORT/AND filter rules. apple-proxy.list includes "
            "push.apple.com and the 5 narrow APNs CIDRs (17.249.0.0/16, 17.252.0.0/16, "
            "17.57.144.0/22, 17.188.128.0/18, 17.188.20.0/23), while intentionally omitting "
            "17.0.0.0/8 because it cannot be restricted to TCP port 5223 (unmatched 17.0.0.0/8 "
            "connections still fall through to final '兜底', which defaults to '代理节点')."
        ),
        "no_resolve_note": (
            "Quantumult X does not document or support a no-resolve modifier on IP-CIDR / IP6-CIDR / "
            "IP-ASN filters. Domain rules (HOST*) are evaluated before DNS resolution; unlisted domains "
            "that miss all HOST* rules and resolve to one of the 24 CN enterprise ASNs in cn-general.list "
            "will match IP-ASN (including overseas cloud IPs under those ASNs)."
        ),
        "ads_exceptions_note": (
            "Quantumult X does not support AND/NOT over remote rule sets. Exceptions (including all "
            "10 glob-equivalent regexes converted to HOST-WILDCARD) are split by resolved policy group "
            "into ads-exceptions-cn.list (中国大陆), ads-exceptions-priority.list (代理节点), and "
            "ads-exceptions-proxy.list (国外网站) ahead of ads.list."
        ),
        "widened_suffix_note": (
            "Three explicitly allowlisted Amazon Route 53 nameserver regexes (.+\\.awsdns-*, 950 unique "
            "zones across foreign-general and cn-general) are intentionally converted to O(1) HOST-SUFFIX "
            "instead of O(N) HOST-WILDCARD (?*.) to keep total HOST-WILDCARD rules below 100. This also "
            "matches their unused apex domains; all other subdomain-only (.+\\.) regexes preserve strict "
            "HOST-WILDCARD (?*.) semantics."
        ),
        "exact_converted_regex_counts": exact_regex_by_file,
        "widened_suffix_regex_counts": widened_suffix_by_file,
        "targeted_wildcard_regex_counts": targeted_wildcard_by_file,
        "skipped_domain_regex_counts": skipped_regex_by_file,
        "files": manifest_files,
        "source_egern_sha256": {
            f"{name}.yaml": sha256_file(egern_dir / f"{name}.yaml")
            for name in sorted(required)
        },
        "output_sha256": {
            f"{name}.list": sha256_file(path)
            for name, path in output_paths.items()
        },
    }

    manifest_path = out_dir.parent / "BUILD-MANIFEST.json"
    manifest_path.write_bytes((json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    print(json.dumps(manifest_files, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
