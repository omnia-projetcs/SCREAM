"""Registry of supported WAF rule compilers."""

from __future__ import annotations

from scream.compilers.aws_waf import AwsWafCompiler
from scream.compilers.azure_waf import AzureWafCompiler
from scream.compilers.base import WafCompiler
from scream.compilers.cloudflare import CloudflareWafCompiler
from scream.compilers.imperva import ImpervaCompiler
from scream.compilers.modsecurity import ModSecurityCompiler

COMPILERS: dict[str, WafCompiler] = {
    "aws_waf": AwsWafCompiler(),
    "azure_waf": AzureWafCompiler(),
    "imperva": ImpervaCompiler(),
    "modsecurity": ModSecurityCompiler(),
    "cloudflare": CloudflareWafCompiler(),
}


def get_compiler(vendor: str) -> WafCompiler:
    if vendor not in COMPILERS:
        supported = ", ".join(sorted(COMPILERS))
        raise KeyError(f"Unknown WAF vendor '{vendor}'. Supported: {supported}")
    return COMPILERS[vendor]


def list_vendors() -> list[str]:
    return list(COMPILERS.keys())
