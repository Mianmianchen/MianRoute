#!/usr/bin/env python3
"""Build native Loon (.list) rule sets from MianRoute's synchronized Egern rule sets.

Uses only the Python standard library so it works reliably both locally and in CI.
"""
import argparse
import hashlib
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
ASN_RE = re.compile(r"^(?:AS)?([1-9][0-9]*)$")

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
    """Resolve where an exempted ad host would route in MianRoute's main pipeline."""
    if matches_rule_set(host, indices["lan"]):
        return "cn"
    if matches_rule_set(host, indices["proxy-priority"]):
        return "proxy"
    if matches_rule_set(host, indices["cn-services"]):
        return "cn"
    if matches_rule_set(host, indices["foreign-proxy"]):
        return "proxy"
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


def format_loon_rules(name: str, data: dict) -> tuple[list[str], dict, int]:
    """Convert an Egern rule set dict into Loon .list lines + stats + skipped regex count."""
    lines: list[str] = []
    counts: dict[str, int] = {}
    seen: set[str] = set()
    no_resolve = bool(data.get("no_resolve"))

    def emit(rule_type: str, value: str, extra: str = "") -> None:
        entry = f"{rule_type},{value}" + (f",{extra}" if extra else "")
        if entry in seen:
            return
        seen.add(entry)
        lines.append(entry)
        counts[rule_type] = counts.get(rule_type, 0) + 1

    for val in data.get("domain_suffix_set", []):
        emit("DOMAIN-SUFFIX", val)
    for val in data.get("domain_set", []):
        emit("DOMAIN", val)
    for val in data.get("domain_keyword_set", []):
        emit("DOMAIN-KEYWORD", val)
    for val in data.get("ip_cidr_set", []):
        rule_type = "IP-CIDR6" if ":" in val else "IP-CIDR"
        emit(rule_type, val, "no-resolve" if no_resolve else "")
    for val in data.get("asn_set", []):
        m = ASN_RE.fullmatch(val)
        if not m:
            raise ValueError(f"Invalid ASN entry in {name}: {val!r}")
        emit("IP-ASN", m.group(1), "no-resolve" if no_resolve else "")

    if name == "foreign-general":
        emit("DOMAIN-SUFFIX", "tw")
    elif name == "cn-general":
        emit("DOMAIN-SUFFIX", "cn")
        emit("GEOIP", "CN")

    skipped_regex = len(data.get("domain_regex_set", []))
    return lines, counts, skipped_regex


def write_list(out_dir: pathlib.Path, name: str, header: str, lines: list[str]) -> pathlib.Path:
    target = out_dir / f"{name}.list"
    content = header + ("\n".join(lines) + "\n" if lines else "")
    target.write_bytes(content.encode("utf-8"))
    return target


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Build native Loon rule sets for MianRoute.")
    parser.add_argument(
        "--egern-dir",
        default=str(ROOT / "egern" / "rules"),
        help="Path to egern/rules directory (default: egern/rules)",
    )
    parser.add_argument(
        "--output",
        default=str(ROOT / "loon" / "rules"),
        help="Output directory for Loon .list files (default: loon/rules)",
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
    skipped_regex_by_file: dict[str, int] = {}
    output_paths: dict[str, pathlib.Path] = {}

    # 1. Split ads-exceptions by resolved MianRoute routing group (since Loon cannot
    #    combine remote rule sets with AND/NOT).
    ex_data = loaded["ads-exceptions"]
    ex_buckets: dict[str, dict[str, list[str]]] = {
        "ads-exceptions-cn": {"domain_suffix_set": [], "domain_set": []},
        "ads-exceptions-proxy": {"domain_suffix_set": [], "domain_set": []},
    }
    for key in ("domain_suffix_set", "domain_set"):
        for host in ex_data.get(key, []):
            bucket = "ads-exceptions-" + classify_ad_exception(host, indices)
            ex_buckets[bucket][key].append(host)

    ex_regex_skipped = len(ex_data.get("domain_regex_set", []))
    if ex_regex_skipped:
        skipped_regex_by_file["ads-exceptions"] = ex_regex_skipped

    ad_header = "# MianRoute public advertising rules for Loon. Generated from egern/rules.\n"
    std_header = "# MianRoute Loon native rule set; generated, no credentials.\n"

    for name, bucket_data in ex_buckets.items():
        lines, counts, _ = format_loon_rules(name, bucket_data)
        output_paths[name] = write_list(out_dir, name, ad_header, lines)
        manifest_files[name] = counts

    # 2. Convert all standard rule files.
    for name in DIRECT_FILES:
        lines, counts, skipped_regex = format_loon_rules(name, loaded[name])
        header = ad_header if name == "ads" else std_header
        output_paths[name] = write_list(out_dir, name, header, lines)
        manifest_files[name] = counts
        if skipped_regex:
            skipped_regex_by_file[name] = skipped_regex

    egern_manifest_path = egern_dir.parent / "BUILD-MANIFEST.json"
    egern_manifest = (
        json.loads(egern_manifest_path.read_text(encoding="utf-8"))
        if egern_manifest_path.is_file()
        else {}
    )

    manifest = {
        "format": "Loon native rule set (.list)",
        "target_version": "Loon 3.5+",
        "validation": "Static syntax and routing-order checks only, not Loon core/device validation",
        "geosite_sha256": egern_manifest.get("geosite_sha256"),
        "geosite_source": egern_manifest.get("geosite_source"),
        "apns_note": (
            "Six TCP/port/IP AND conditions are defined in templates/loon.conf [Rule] "
            "with no-resolve; apple-proxy.list contains the domain rules. Enable "
            "'Include All Networks' and 'Include APNs' in Loon iOS settings."
        ),
        "ads_exceptions_note": (
            "Loon does not support AND/NOT over remote rule sets. Non-regex exceptions are "
            "split into ads-exceptions-cn.list and ads-exceptions-proxy.list ahead of ads.list."
        ),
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
