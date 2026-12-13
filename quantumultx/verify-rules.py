#!/usr/bin/env python3
"""Static validator and Quantumult X routing-order simulator for MianRoute QX outputs."""
import hashlib
import importlib.util
import ipaddress
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONF = ROOT / "templates" / "quantumultx.conf"
QX_DIR = ROOT / "quantumultx"
BUILDER = QX_DIR / "build-rules.py"
RULES_DIR = QX_DIR / "rules"
MANIFEST = QX_DIR / "BUILD-MANIFEST.json"

ALLOWED_RULE_TYPES = {
    "HOST",
    "HOST-SUFFIX",
    "HOST-KEYWORD",
    "HOST-WILDCARD",
    "IP-CIDR",
    "IP6-CIDR",
    "IP-ASN",
    "GEOIP",
}
BUILTIN_POLICIES_LOWER = {"direct", "reject", "proxy"}

# Reuse the curated ad-blocking test corpus from maintenance/verify_ads.py.
BLOCK_HOSTS = set("""
googleads.g.doubleclick.net pagead2.googlesyndication.com www.google-analytics.com
ads.pubmatic.com adservice.sigmob.cn api-access.pangolin-sdk-toutiao.com
mobads.baidu.com tracker.adform.net sdk.adhuanxiao.com
www.googleadservices.com pagead.l.doubleclick.net
""".split())
BLOCK_HOSTS.update(json.loads((ROOT / "maintenance/ad-endpoints.json").read_text())["exact"])

NORMAL_HOSTS = set("""
m1.ad.10010.com
apps.apple.com
itunes.apple.com
courier.push.apple.com
gsp10-ssl-cn.ls.apple.com
icloud.com
icloud.com.cn
appleid.apple.com
account.apple.com
apple-pay-gateway.apple.com
www.paypal.com
www.paypalobjects.com
checkout.paypal.com
api-m.paypal.com
chatgpt.com
api.openai.com
auth.openai.com
oaistatic.com
files.oaiusercontent.com
gemini.google.com
generativelanguage.googleapis.com
dl.steam.clngaa.com
store.steampowered.com
login.microsoftonline.com
partner.microsoftonline-m.net.cn
www.kwai.com
kwai.com
www.taobao.com
trade.taobao.com
login.taobao.com
www.jd.com
passport.jd.com
a.klaviyo.com
static.addtoany.com
app.adjust.com
bdad.123pan.cn
api.bilibili.com
www.douyin.com
www.zhihu.com
open.weixin.qq.com
pay.weixin.qq.com
a0.app.xiaomi.com
vd6.l.qq.com
xp.apple.com
gdmf.apple.com
mesu.apple.com
swcdn.apple.com
init.push.apple.com
gateway.icloud.com
icloud-content.com
buy.itunes.apple.com
iosapps.itunes.apple.com
api.github.com
github.com
raw.githubusercontent.com
dl.google.com
play.googleapis.com
login.live.com
files.pythonhosted.org
api.steampowered.com
steamcommunity.com
www.ximalaya.com
mobile.ximalaya.com
www.bilibili.com
www.xiaohongshu.com
www.weixin.qq.com
alipay.com
www.alipay.com
www.123pan.com
www.microsoft.com
support.apple.com
""".split())


def parse_conf(path: pathlib.Path) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";") or line.startswith("//"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
        else:
            raise AssertionError(f"Line outside section in {path}: {raw!r}")
    return sections


def wildcard_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a Quantumult X HOST-WILDCARD (* = 0+ chars, ? = 1 char) into regex."""
    parts = ["^"]
    for ch in pattern.lower():
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    parts.append("$")
    return re.compile("".join(parts))


def is_valid_policy(name: str, custom_policies: set[str]) -> bool:
    return name in custom_policies or name.lower() in BUILTIN_POLICIES_LOWER


def validate_conf_and_manifest() -> tuple[list[tuple[str, str]], list[str]]:
    sections = parse_conf(CONF)
    for required in (
        "general",
        "dns",
        "policy",
        "server_remote",
        "filter_remote",
        "server_local",
        "filter_local",
        "mitm",
    ):
        assert required in sections, f"Missing [{required}] in {CONF}"

    # Verify [general] settings.
    general_kv: dict[str, str] = {}
    for line in sections["general"]:
        assert "=" in line, f"Unexpected line in [general]: {line}"
        k, v = [p.strip() for p in line.split("=", 1)]
        general_kv[k] = v
    assert "server_check_url" in general_kv
    assert "server_check_timeout" in general_kv
    assert general_kv.get("fallback_udp_policy") == "reject"
    assert general_kv.get("dns_reject_domain_behavior") == "loopback"
    assert "dns_exclusion_list" in general_kv
    if "excluded_routes" in general_kv:
        excluded = [x.strip() for x in general_kv["excluded_routes"].split(",") if x.strip()]
        assert "198.18.0.0/15" not in excluded, "Fake-IP range 198.18.0.0/15 must not be excluded"
        for cidr in excluded:
            ipaddress.ip_network(cidr, strict=False)

    # Verify [dns] settings.
    dns_lines = sections["dns"]
    assert "no-ipv6" in dns_lines, "Expected no-ipv6 in [dns]"
    if "no-system" in dns_lines:
        assert any(
            line.startswith(("server", "doh-server", "doq-server")) for line in dns_lines
        ), "no-system requires at least one explicit DNS server"

    # Parse [policy] and verify no collision with built-in direct/reject/proxy.
    custom_policies: set[str] = set()
    policy_entries: list[tuple[str, str, list[str]]] = []
    for line in sections["policy"]:
        assert "=" in line, f"Invalid [policy] line: {line}"
        kind, rhs = [p.strip() for p in line.split("=", 1)]
        assert kind in ("static", "available", "round-robin", "dest-hash", "url-latency-benchmark", "ssid")
        parts = [p.strip() for p in rhs.split(",") if p.strip()]
        assert len(parts) >= 2, f"Policy needs a name and at least one candidate: {line}"
        name = parts[0]
        assert name.lower() not in BUILTIN_POLICIES_LOWER, (
            f"Custom policy {name!r} collides with Quantumult X built-in policy"
        )
        assert name not in custom_policies, f"Duplicate policy {name!r}"
        custom_policies.add(name)
        policy_entries.append((kind, name, parts[1:]))

    # Validate candidate references & fail-closed default for primary selector.
    primary_candidates = None
    for _, name, candidates in policy_entries:
        non_kv = [c for c in candidates if "=" not in c]
        if name == "代理节点":
            primary_candidates = non_kv
        for c in non_kv:
            assert is_valid_policy(c, custom_policies), f"Unknown policy member {c!r} in policy {name!r}"
    assert primary_candidates and primary_candidates[0].lower() == "reject", (
        "Primary policy '代理节点' must default to fail-closed 'reject'"
    )

    # Verify [filter_local] ends with final and does not preempt [filter_remote].
    local_rules = sections["filter_local"]
    assert local_rules, "[filter_local] must contain final rule"
    assert local_rules[-1].lower().startswith("final,"), "final must be the last entry in [filter_local]"
    for line in local_rules:
        lower = re.sub(r"\s+", "", line.lower())
        assert not lower.startswith("host-suffix,cn,"), "host-suffix,cn must not be in [filter_local]"
        assert not lower.startswith("host-suffix,tw,"), "host-suffix,tw must not be in [filter_local]"
        assert not lower.startswith("geoip,cn,"), "geoip,cn must not be in [filter_local]"
        policy = line.rsplit(",", 1)[-1].strip()
        assert is_valid_policy(policy, custom_policies), f"Unknown policy {policy!r} in [filter_local]: {line}"

    # Verify [filter_remote] entries match local quantumultx/rules/*.list files.
    remote_rules: list[tuple[str, str]] = []
    prefix = "https://raw.githubusercontent.com/Mianmianchen/MianRoute/main/quantumultx/rules/"
    for line in sections["filter_remote"]:
        parts = [p.strip() for p in line.split(",")]
        url = parts[0]
        assert url.startswith(prefix), f"Unexpected [filter_remote] URL: {url}"
        filename = url[len(prefix):]
        assert (RULES_DIR / filename).is_file(), f"Missing rule file referenced by conf: {filename}"
        kv = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
        policy = kv["force-policy"].strip()
        assert is_valid_policy(policy, custom_policies), f"Unknown force-policy {policy!r}: {line}"
        assert kv.get("enabled", "").strip() == "true"
        assert kv.get("opt-parser", "").strip() == "false"
        assert kv.get("update-interval", "").strip() == "86400"
        remote_rules.append((filename, policy))

    # Validate manifest hashes and every line of every .list file.
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for filename, expected_sha in manifest["output_sha256"].items():
        path = RULES_DIR / filename
        assert path.is_file(), f"Missing output file: {path}"
        actual_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        assert actual_sha == expected_sha, f"SHA-256 mismatch for {filename}"

        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            fields = [f.strip() for f in line.split(",")]
            assert len(fields) == 3, f"QX filter line must have exactly 3 fields in {filename}: {line}"
            kind, value, policy_col = fields
            assert kind in ALLOWED_RULE_TYPES, f"Unsupported QX rule type {kind!r} in {filename}: {line}"
            assert value and policy_col, f"Empty field in {filename}: {line}"
            assert policy_col.lower() != "no-resolve", f"no-resolve is invalid in QX ({filename}): {line}"

            if kind == "IP-CIDR":
                net = ipaddress.ip_network(value, strict=False)
                assert net.version == 4, f"IPv6 CIDR must use IP6-CIDR in {filename}: {line}"
                if filename == "apple-proxy.list":
                    assert value != "17.0.0.0/8", "17.0.0.0/8 must not be in apple-proxy.list without port guard"
            elif kind == "IP6-CIDR":
                net = ipaddress.ip_network(value, strict=False)
                assert net.version == 6, f"IPv4 CIDR must use IP-CIDR in {filename}: {line}"
            elif kind == "IP-ASN":
                assert value.isdigit(), f"Bad IP-ASN rule in {filename}: {line}"
            elif kind == "GEOIP":
                assert value.isalpha(), f"Bad GEOIP rule in {filename}: {line}"

    return remote_rules, local_rules


def load_list_index(path: pathlib.Path) -> dict:
    exact, suffix, keyword, wildcards, cidrs, asns, geoips = set(), set(), [], [], [], [], []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        k, v, _ = [f.strip() for f in line.split(",")]
        v_lower = v.lower()
        if k == "HOST":
            exact.add(v_lower)
        elif k == "HOST-SUFFIX":
            suffix.add(v_lower)
        elif k == "HOST-KEYWORD":
            keyword.append(v_lower)
        elif k == "HOST-WILDCARD":
            wildcards.append(wildcard_to_regex(v_lower))
        elif k in ("IP-CIDR", "IP6-CIDR"):
            cidrs.append(ipaddress.ip_network(v, strict=False))
        elif k == "IP-ASN":
            asns.append(int(v))
        elif k == "GEOIP":
            geoips.append(v.upper())
    return {
        "exact": exact,
        "suffix": suffix,
        "keyword": keyword,
        "wildcards": wildcards,
        "cidrs": cidrs,
        "asns": asns,
        "geoips": geoips,
    }


def parents(host: str) -> list[str]:
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


def simulate_domain(host: str, compiled_remotes: list[tuple[str, dict, str]], final_policy: str) -> str:
    """Simulate Quantumult X domain-first matching across [filter_remote]."""
    h = host.lower()
    ps = parents(h)
    for _, idx, policy in compiled_remotes:
        if (
            h in idx["exact"]
            or any(p in idx["suffix"] for p in ps)
            or any(kw in h for kw in idx["keyword"])
            or any(rx.match(h) for rx in idx["wildcards"])
        ):
            return policy
    return final_policy


def verify_subonly_allowlist() -> None:
    """Ensure only explicitly allowlisted Route 53 subonly regexes widen to HOST-SUFFIX."""
    prev_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("qx_build_rules", BUILDER)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev_bytecode

    # Non-allowlisted subonly regexes MUST stay strict HOST-WILDCARD (?*.) and mode 'exact'.
    for pattern, expected_rules in (
        (r".+\.subonly-guard\.example\.com$", [("HOST-WILDCARD", "?*.subonly-guard.example.com")]),
        (
            r".+\.subonly-guard-[0-1]\.cn$",
            [
                ("HOST-WILDCARD", "?*.subonly-guard-0.cn"),
                ("HOST-WILDCARD", "?*.subonly-guard-1.cn"),
            ],
        ),
    ):
        rules, mode = mod.regex_to_qx_rules(pattern)
        assert mode == "exact", f"Non-allowlisted subonly regex {pattern!r} got unexpected mode {mode!r}"
        assert rules == expected_rules, f"Non-allowlisted subonly regex {pattern!r} emitted {rules!r}"

    # Allowlisted Route 53 regexes MUST report mode 'widened_suffix' (never 'exact') and emit HOST-SUFFIX.
    for pattern in mod.WIDENED_SUBONLY_TO_SUFFIX_REGEXES:
        rules, mode = mod.regex_to_qx_rules(pattern)
        assert mode == "widened_suffix", f"Allowlisted regex {pattern!r} expected 'widened_suffix', got {mode!r}"
        assert rules and all(kind == "HOST-SUFFIX" for kind, _ in rules), (
            f"Allowlisted regex {pattern!r} expected HOST-SUFFIX rules"
        )

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert manifest.get("widened_suffix_note"), "Missing widened_suffix_note in BUILD-MANIFEST.json"
    assert manifest.get("widened_suffix_regex_counts") == {
        "foreign-general": 3,
        "cn-general": 2,
    }, f"Unexpected widened_suffix_regex_counts: {manifest.get('widened_suffix_regex_counts')!r}"


def main() -> None:
    remote_rules, local_rules = validate_conf_and_manifest()
    verify_subonly_allowlist()
    final_policy = local_rules[-1].split(",", 1)[1].strip()
    compiled = [(fn, load_list_index(RULES_DIR / fn), policy) for fn, policy in remote_rules]

    # Verify all ad test hosts are routed to 广告 and all normal hosts are NOT routed to 广告.
    bad_block = [h for h in sorted(BLOCK_HOSTS) if simulate_domain(h, compiled, final_policy) != "广告"]
    bad_normal = [h for h in sorted(NORMAL_HOSTS) if simulate_domain(h, compiled, final_policy) == "广告"]
    if bad_block or bad_normal:
        raise SystemExit(f"Ad routing mismatch! missed_block={bad_block}, false_positive={bad_normal}")

    # Verify key routing expectations across all policy groups + converted regex/wildcard rules.
    expected = {
        "m1.ad.10010.com": "中国大陆",
        "kwai.com": "中国大陆",
        "www.kwai.com": "中国大陆",
        # Exact policy-group parity for ad exceptions under proxy-priority:
        "www3.doubleclick.net": "代理节点",
        "5471782.fls.doubleclick.net": "代理节点",
        "app.adjust.com": "国外网站",
        # Converted ads-exceptions HOST-WILDCARD tests (exempted before ads.list):
        "cdn.us1.exponea.com": "国外网站",
        "sub.cdn.us2.exponea.com": "国外网站",
        "data-123.herz-fuer-tiere.de": "国外网站",
        "clk99.tradedoubler.com": "国外网站",
        "paypal.cn": "代理节点",
        "microsoft.cn": "代理节点",
        "partner.microsoftonline-m.net.cn": "代理节点",
        "amazon.cn": "代理节点",
        "dl.steam.clngaa.com": "中国大陆",
        "store.steampowered.com": "代理节点",
        # Recovered Epic Games Tencent Cloud COS & Akamai download CDN rules (foreign-proxy):
        "cdn1-epicgames-1251447533.file.myqcloud.com": "代理节点",
        "epicgames-download1-1251447533.file.myqcloud.com": "代理节点",
        "epicgames-download2.akamaized.net": "代理节点",
        # Ensure normal myqcloud.com domains remain 中国大陆:
        "other-bucket.file.myqcloud.com": "中国大陆",
        "icloud.com.cn": "Apple直连",
        "gsp10-ssl-cn.ls.apple.com": "Apple直连",
        "apps.apple.com": "Apple代理",
        "courier.push.apple.com": "Apple代理",
        "apple.cn": "Apple代理",
        "chatgpt.com": "国外网站",
        "www.taobao.com": "中国大陆",
        # Explicitly allowlisted AWS Route 53 regexes (present in both foreign-general and cn-general;
        # foreign-general precedes cn-general identically to Egern/Nikki):
        "ns-101.awsdns-cn-05.com": "国外网站",
        "a.b.awsdns-cn-00.com": "国外网站",
        "ns-102.awsdns-cn-3a.cn": "国外网站",
        "ns-103.awsdns-99.co.uk": "国外网站",
        # Intentionally widened Route 53 apex zones (no user-facing web services):
        "awsdns-cn-00.com": "国外网站",
        "awsdns-cn-3a.cn": "国外网站",
        # Out-of-range boundaries must NOT match AWS Route 53 rules:
        "xawsdns-cn-00.com": "兜底",
        "awsdns-cn-00.co.uk": "兜底",
        "ns.awsdns-cn-3f.cn": "中国大陆",
        "awsdns-cn-aa.cn": "中国大陆",
        # Recovered finite-expansion & wildcard regexes in foreign-general:
        "apiproxy-device-prod-nlb-abc.amazonaws.com": "国外网站",
        "assets-mihayo.akamaized.net": "国外网站",
        "zh.okaapps.com": "国外网站",
        "api.zh.okaapps.com": "国外网站",
        "hses3.akamaized.net": "国外网站",
        "sub.gaogediao.org": "国外网站",
        "unlisted-example.cn": "中国大陆",
        "unlisted-example.tw": "国外网站",
        "unlisted-example.example": "direct",
        "unlisted-example.org": "兜底",
    }
    for host, want in expected.items():
        got = simulate_domain(host, compiled, final_policy)
        assert got == want, f"Route mismatch for {host}: got {got!r}, want {want!r}"

    total_wildcards = sum(len(idx["wildcards"]) for _, idx, _ in compiled)
    assert total_wildcards < 100, (
        f"Total HOST-WILDCARD rules ({total_wildcards}) must stay below 100 to avoid Quantumult X matching slowdown"
    )

    print(
        f"Quantumult X validation passed: {len(remote_rules)} remote filter lists, "
        f"{total_wildcards} total HOST-WILDCARD rules (<100), "
        f"subonly allowlist guardrails verified, "
        f"{len(BLOCK_HOSTS)} ad hosts blocked, {len(NORMAL_HOSTS)} normal hosts preserved, "
        f"{len(expected)} key routing assertions passed."
    )


if __name__ == "__main__":
    main()
