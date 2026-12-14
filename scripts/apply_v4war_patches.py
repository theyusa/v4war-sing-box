#!/usr/bin/env python3
"""Idempotent v4war patcher for sing-box / sing-box-lx."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# include/*.go files that MUST remain excluded from !with_lite_protocols gating.
KEEP_IN_LITE = {
    "acme.go",
    "acme_stub.go",
    "clashapi.go",
    "clashapi_stub.go",
    "lx_chain.go",
    "lx_chain_stub.go",
    "oom_killer.go",
    "openconnect.go",
    "openconnect_stub.go",
    "openvpn.go",
    "openvpn_stub.go",
    "quic_lite.go",
    "quic_lite_stub.go",
    "registry.go",
    "registry_lite.go",
    "registry_lite_test.go",
    "trusttunnel.go",
    "trusttunnel_stub.go",
    "tz_android.go",
    "tz_ios.go",
    "v2rayapi.go",
    "v2rayapi_stub.go",
    "v2rayxhttp.go",
    "wireguard.go",
    "wireguard_stub.go",
}


def read_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def write_text(rel: str, content: str) -> None:
    path = ROOT / rel
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def replace_once(content: str, old: str, new: str, label: str) -> str:
    if new in content:
        return content
    count = content.count(old)
    if count != 1:
        raise RuntimeError(f"{label}: expected 1 match for anchor, found {count}")
    return content.replace(old, new, 1)


def patch_constant_dns() -> None:
    rel = "constant/dns.go"
    s = read_text(rel)
    s = replace_once(
        s,
        '\tDNSTypeOpenVPN     = "openvpn"\n',
        '\tDNSTypeOpenVPN     = "openvpn"\n\tDNSTypeAdblock     = "adblock"\n',
        f"{rel}:dns-type-adblock",
    )
    write_text(rel, s)


def patch_option_dns() -> None:
    rel = "option/dns.go"
    s = read_text(rel)
    s = replace_once(
        s,
        "type RawLocalDNSServerOptions struct {",
        """type AdblockDNSServerOptions struct {
\tResponseType string `json:"response_type,omitempty"`
}

type RawLocalDNSServerOptions struct {""",
        f"{rel}:adblock-options",
    )
    write_text(rel, s)


def patch_dns_router() -> None:
    rel = "dns/router.go"
    s = read_text(rel)
    s = replace_once(
        s,
        """func (r *Router) Exchange(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {
\texchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message)
\tif exchangeCtx == nil {
\t\treturn earlyResponse, err
\t}
\tctx = exchangeCtx.ctx
\tvar (""",
        """func (r *Router) Exchange(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {
\texchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message)
\tif exchangeCtx == nil {
\t\treturn earlyResponse, err
\t}
\tctx = exchangeCtx.ctx
\tif options.Transport == nil {
\t\tif hook := AdblockHookFromContext(r.ctx); hook != nil {
\t\t\tdecision := hook.CheckDomain(exchangeCtx.metadata.Domain)
\t\t\thook.RecordQuery(exchangeCtx.metadata.Domain, decision.Blocked, decision.Reason, time.Now().UnixMilli())
\t\t\tif decision.Blocked {
\t\t\t\treturn NewAdblockBlockedResponse(message, ""), nil
\t\t\t}
\t\t\tctx = contextWithAdblockLogged(ctx)
\t\t}
\t}
\tvar (""",
        f"{rel}:exchange-hook",
    )
    s = replace_once(
        s,
        """func (r *Router) ExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, callback func(response *mDNS.Msg, err error)) {
\texchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message)
\tif exchangeCtx == nil {
\t\tcallback(earlyResponse, err)
\t\treturn
\t}
\tctx = exchangeCtx.ctx
\tif options.Transport != nil {""",
        """func (r *Router) ExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, callback func(response *mDNS.Msg, err error)) {
\texchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message)
\tif exchangeCtx == nil {
\t\tcallback(earlyResponse, err)
\t\treturn
\t}
\tctx = exchangeCtx.ctx
\tif options.Transport == nil {
\t\tif hook := AdblockHookFromContext(r.ctx); hook != nil {
\t\t\tdecision := hook.CheckDomain(exchangeCtx.metadata.Domain)
\t\t\thook.RecordQuery(exchangeCtx.metadata.Domain, decision.Blocked, decision.Reason, time.Now().UnixMilli())
\t\t\tif decision.Blocked {
\t\t\t\tcallback(NewAdblockBlockedResponse(message, ""), nil)
\t\t\t\treturn
\t\t\t}
\t\t\tctx = contextWithAdblockLogged(ctx)
\t\t}
\t}
\tif options.Transport != nil {""",
        f"{rel}:exchange-async-hook",
    )
    s = replace_once(
        s,
        """\tmetadata.DestinationAddressMatchFromResponse = false
\tif options.Transport != nil {
\t\ttransport := options.Transport
\t\tif options.Strategy == C.DomainStrategyAsIS {""",
        """\tmetadata.DestinationAddressMatchFromResponse = false
\tif options.Transport == nil {
\t\tif hook := AdblockHookFromContext(r.ctx); hook != nil {
\t\t\tdecision := hook.CheckDomain(metadata.Domain)
\t\t\thook.RecordQuery(metadata.Domain, decision.Blocked, decision.Reason, time.Now().UnixMilli())
\t\t\tif decision.Blocked {
\t\t\t\treturn nil, &R.RejectedError{Cause: E.New("blocked by adblock: ", decision.Reason)}
\t\t\t}
\t\t}
\t}
\tif options.Transport != nil {
\t\ttransport := options.Transport
\t\tif options.Strategy == C.DomainStrategyAsIS {""",
        f"{rel}:lookup-hook",
    )
    write_text(rel, s)


def patch_include_files() -> None:
    reg_rel = "include/registry.go"
    rs = read_text(reg_rel)
    if "//go:build !with_lite_protocols" not in rs:
        rs = "//go:build !with_lite_protocols\n\n" + rs
    rs = replace_once(
        rs,
        '\t"github.com/sagernet/sing-box/dns/transport"\n\t"github.com/sagernet/sing-box/dns/transport/fakeip"\n',
        '\t"github.com/sagernet/sing-box/dns/transport"\n\t"github.com/sagernet/sing-box/dns/transport/adblock"\n\t"github.com/sagernet/sing-box/dns/transport/fakeip"\n',
        f"{reg_rel}:import-adblock",
    )
    rs = replace_once(
        rs,
        "\tresolved.RegisterTransport(registry)\n",
        "\tresolved.RegisterTransport(registry)\n\tadblock.RegisterTransport(registry)\n",
        f"{reg_rel}:register-adblock",
    )
    write_text(reg_rel, rs)

    xhttp_rel = "include/v2rayxhttp.go"
    xs = read_text(xhttp_rel)
    if "with_lite_protocols" not in xs:
        xs = replace_once(
            xs,
            "//go:build with_xhttp\n",
            "//go:build with_xhttp || with_lite_protocols\n",
            f"{xhttp_rel}:build-tag",
        )
        write_text(xhttp_rel, xs)

    include_dir = ROOT / "include"
    for path in sorted(include_dir.glob("*.go")):
        name = path.name
        if name in KEEP_IN_LITE:
            continue
        rel = f"include/{name}"
        content = read_text(rel)
        first_line, sep, rest = content.partition("\n")
        m = re.match(r"^//go:build\s+(.+)$", first_line)
        if not m:
            continue
        expr = m.group(1).strip()
        if "with_lite_protocols" in expr:
            continue
        if name in ("quic.go", "quic_stub.go"):
            new_first = f"//go:build {expr} && !with_lite_protocols"
        else:
            new_first = f"//go:build ({expr}) && !with_lite_protocols"
        write_text(rel, new_first + sep + rest)


def main() -> int:
    patch_constant_dns()
    patch_option_dns()
    patch_dns_router()
    patch_include_files()
    print("Applied v4war sing-box patches cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
