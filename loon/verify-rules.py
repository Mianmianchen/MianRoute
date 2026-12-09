#!/usr/bin/env python3
"""Static validator and Loon routing-order simulator for MianRoute Loon outputs."""
import hashlib
import ipaddress
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONF = ROOT / "templates" / "loon.conf"
LOON_DIR = ROOT / "loon"
RULES_DIR = LOON_DIR / "rules"
MANIFEST = LOON_DIR / "BUILD-MANIFEST.json"

ALLOWED_RULE_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "GEOIP",
}
BUILTIN_POLICIES = {"DIRECT", "REJECT", "PROXY"}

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
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
        else:
            raise AssertionError(f"Line outside section in {path}: {raw!r}")
    return sections


def validate_conf_and_manifest() -> tuple[list[tuple[str, str]], list[str]]:
    sections = parse_conf(CONF)
    for required in ("General", "Proxy Group", "Rule", "Remote Rule"):
        assert required in sections, f"Missing [{required}] in {CONF}"

    # Verify no deprecated General options are present.
    general_keys = {line.split("=", 1)[0].strip() for line in sections["General"] if "=" in line}
    for deprecated in ("ipv6", "switch-node-after-failure-times", "force-http-engine-hosts", "skip-first-packet"):
        assert deprecated not in general_keys, f"Deprecated option {deprecated!r} in [General]"
    assert "ip-mode" in general_keys and "ipv6-vif" in general_keys
    assert "geoip-url" in general_keys and "ipasn-url" in general_keys

    # Collect defined policy groups.
    groups: set[str] = set()
    for line in sections["Proxy Group"]:
        name, rhs = [part.strip() for part in line.split("=", 1)]
        groups.add(name)
    valid_policies = groups | BUILTIN_POLICIES

    # Verify [Rule] has FINAL last, valid policies, and no DOMAIN-SUFFIX,cn / GEOIP,CN preempting remote rules.
    local_rules = sections["Rule"]
    assert local_rules[-1].startswith("FINAL,"), "FINAL must be the last entry in [Rule]"
    for line in local_rules:
        assert not line.startswith("DOMAIN-SUFFIX,cn,"), "DOMAIN-SUFFIX,cn must not be in local [Rule]"
        assert not line.startswith("GEOIP,CN,"), "GEOIP,CN must not be in local [Rule]"
        policy = line.rsplit(",", 1)[-1].strip()
        assert policy in valid_policies, f"Unknown policy {policy!r} in [Rule]: {line}"

    # Verify [Remote Rule] entries match local loon/rules/*.list files.
    remote_rules: list[tuple[str, str]] = []
    prefix = "https://raw.githubusercontent.com/Mianmianchen/MianRoute/main/loon/rules/"
    for line in sections["Remote Rule"]:
        parts = [p.strip() for p in line.split(",")]
        url = parts[0]
        assert url.startswith(prefix), f"Unexpected Remote Rule URL: {url}"
        filename = url[len(prefix):]
        assert (RULES_DIR / filename).is_file(), f"Missing rule file referenced by conf: {filename}"
        kv = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
        policy = kv["policy"].strip()
        assert policy in valid_policies, f"Unknown policy {policy!r} in [Remote Rule]: {line}"
        assert kv.get("enabled", "").strip() == "true"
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
            if not line or line.startswith("#"):
                continue
            fields = line.split(",")
            kind = fields[0]
            assert kind in ALLOWED_RULE_TYPES, f"Unsupported Loon rule type {kind!r} in {filename}: {line}"
            if kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"):
                assert len(fields) == 2 and fields[1], f"Bad domain rule in {filename}: {line}"
            elif kind in ("IP-CIDR", "IP-CIDR6"):
                assert len(fields) in (2, 3), f"Bad CIDR rule in {filename}: {line}"
                ipaddress.ip_network(fields[1], strict=False)
                if len(fields) == 3:
                    assert fields[2] == "no-resolve", f"Bad CIDR option in {filename}: {line}"
            elif kind == "IP-ASN":
                assert len(fields) in (2, 3) and fields[1].isdigit(), f"Bad IP-ASN rule in {filename}: {line}"
                if len(fields) == 3:
                    assert fields[2] == "no-resolve"
            elif kind == "GEOIP":
                assert len(fields) in (2, 3) and fields[1].isalpha(), f"Bad GEOIP rule in {filename}: {line}"

    return remote_rules, local_rules


def load_list_index(path: pathlib.Path) -> dict:
    exact, suffix, keyword, cidrs, asns, geoips = set(), set(), [], [], [], []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(",")
        k = fields[0]
        if k == "DOMAIN":
            exact.add(fields[1])
        elif k == "DOMAIN-SUFFIX":
            suffix.add(fields[1])
        elif k == "DOMAIN-KEYWORD":
            keyword.append(fields[1])
        elif k in ("IP-CIDR", "IP-CIDR6"):
            cidrs.append((ipaddress.ip_network(fields[1], strict=False), len(fields) == 3 and fields[2] == "no-resolve"))
        elif k == "IP-ASN":
            asns.append((int(fields[1]), len(fields) == 3 and fields[2] == "no-resolve"))
        elif k == "GEOIP":
            geoips.append((fields[1].upper(), len(fields) == 3 and fields[2] == "no-resolve"))
    return {"exact": exact, "suffix": suffix, "keyword": keyword, "cidrs": cidrs, "asns": asns, "geoips": geoips}


def parents(host: str) -> list[str]:
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


def simulate_domain(host: str, compiled_remotes: list[tuple[str, dict, str]], final_policy: str) -> str:
    """Simulate Loon 3.0.3+ domain-first matching across [Remote Rule]."""
    ps = parents(host)
    for _, idx, policy in compiled_remotes:
        if host in idx["exact"] or any(p in idx["suffix"] for p in ps) or any(kw in host for kw in idx["keyword"]):
            return policy
    return final_policy


def main() -> None:
    remote_rules, local_rules = validate_conf_and_manifest()
    final_policy = local_rules[-1].split(",", 1)[1].strip()
    compiled = [(fn, load_list_index(RULES_DIR / fn), policy) for fn, policy in remote_rules]

    # Verify all ad test hosts are routed to 广告 and all normal hosts are NOT routed to 广告.
    bad_block = [h for h in sorted(BLOCK_HOSTS) if simulate_domain(h, compiled, final_policy) != "广告"]
    bad_normal = [h for h in sorted(NORMAL_HOSTS) if simulate_domain(h, compiled, final_policy) == "广告"]
    if bad_block or bad_normal:
        raise SystemExit(f"Ad routing mismatch! missed_block={bad_block}, false_positive={bad_normal}")

    # Verify key routing expectations across all policy groups.
    expected = {
        "m1.ad.10010.com": "中国大陆",
        "kwai.com": "中国大陆",
        "www.kwai.com": "中国大陆",
        "www3.doubleclick.net": "国外网站",
        "app.adjust.com": "国外网站",
        "paypal.cn": "PROXY",
        "microsoft.cn": "PROXY",
        "partner.microsoftonline-m.net.cn": "PROXY",
        "amazon.cn": "PROXY",
        "dl.steam.clngaa.com": "中国大陆",
        "store.steampowered.com": "PROXY",
        "icloud.com.cn": "Apple直连",
        "gsp10-ssl-cn.ls.apple.com": "Apple直连",
        "apps.apple.com": "Apple代理",
        "courier.push.apple.com": "Apple代理",
        "apple.cn": "Apple代理",
        "chatgpt.com": "国外网站",
        "www.taobao.com": "中国大陆",
        "unlisted-example.cn": "中国大陆",
        "unlisted-example.tw": "国外网站",
        "unlisted-example.example": "DIRECT",
        "unlisted-example.org": "兜底",
    }
    for host, want in expected.items():
        got = simulate_domain(host, compiled, final_policy)
        assert got == want, f"Route mismatch for {host}: got {got!r}, want {want!r}"

    print(
        f"Loon validation passed: {len(remote_rules)} remote rule sets, "
        f"{len(BLOCK_HOSTS)} ad hosts blocked, {len(NORMAL_HOSTS)} normal hosts preserved, "
        f"{len(expected)} key routing assertions passed."
    )


if __name__ == "__main__":
    main()
