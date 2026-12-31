"""Configuration loading for the bounty-agents framework."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


@dataclass
class LLMConfig:
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    temperature: float = 0.2
    max_tokens: int = 1500


@dataclass
class PolicyConfig:
    # Load control (operator-tunable; defaults sized for authorized
    # program testing, not throttled to a crawl)
    max_requests_per_host_per_minute: int = 120
    request_min_interval_ms: int = 200
    max_total_requests: int = 100000
    # Technique gates (defaults match what most programs prohibit)
    allow_dos_tests: bool = False
    allow_email_bombing: bool = False
    allow_bruteforce_others: bool = False
    allow_destructive: bool = False
    allow_captcha_solving: bool = False
    allow_auto_registration: bool = True
    require_manual_report_submission: bool = True
    # own-account wrong-password repetition to detect missing rate limits
    allow_ratelimit_probe: bool = False
    # informational tier marker for AUTHORIZATION.md (no enforcement:
    # gated classes are single-keyed by their flags below)
    escalation_tier: int = 1
    # per-phase step budget: runaway protection only
    phase_request_budget: int = 3000


@dataclass
class HttpConfig:
    user_agents: list = field(default_factory=lambda: [
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    ])
    # Program-required headers injected into EVERY request (e.g.
    # Intigriti's mandatory X-Bug-Bounty identification header).
    extra_headers: dict = field(default_factory=dict)
    timeout: int = 15
    verify_tls: bool = True
    max_crawl_depth: int = 2
    max_pages_per_host: int = 200


@dataclass
class ReconConfig:
    use_crtsh: bool = True
    use_passive_urls: bool = True     # wayback CDX / OTX / urlscan.io
    subdomain_fuzz: bool = False


@dataclass
class Config:
    target_name: str = "target"
    root_domain: str = "example.com"
    seed_urls: list = field(default_factory=list)
    scope_in: list = field(default_factory=list)
    scope_out: list = field(default_factory=list)
    allowed_schemes: list = field(default_factory=lambda: ["http", "https"])
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    llm: Optional[LLMConfig] = None
    http: HttpConfig = field(default_factory=HttpConfig)
    recon: ReconConfig = field(default_factory=ReconConfig)
    proxies: list = field(default_factory=list)
    tools: dict = field(default_factory=dict)
    wordlists: dict = field(default_factory=dict)
    auth: dict = field(default_factory=dict)
    mailbox: dict = field(default_factory=dict)
    captcha: dict = field(default_factory=dict)
    oob: dict = field(default_factory=dict)
    workspace: str = "workspace"
    dry_run: bool = False


def _apply(data: dict, obj) -> None:
    """Apply matching keys from a dict onto a dataclass instance."""
    if not isinstance(data, dict):
        return
    for key, value in data.items():
        if hasattr(obj, key):
            setattr(obj, key, value)


def load_config(path: str, dry_run: bool = False,
                root_domain_override: Optional[str] = None) -> Config:
    """Load YAML config file into a Config dataclass."""
    cfg = Config()
    if path and os.path.isfile(path):
        if yaml is None:
            raise RuntimeError("pyyaml is required to read the config file "
                               "(pip install pyyaml)")
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    else:
        data = {}

    target = data.get("target", {}) or {}
    cfg.target_name = target.get("name") or cfg.target_name
    cfg.root_domain = target.get("root_domain") or cfg.root_domain
    cfg.seed_urls = target.get("seed_urls") or []

    if root_domain_override:
        cfg.root_domain = root_domain_override

    scope = data.get("scope", {}) or {}
    cfg.scope_in = scope.get("in_scope") or [cfg.root_domain]
    cfg.scope_out = scope.get("out_of_scope") or []
    cfg.allowed_schemes = scope.get("allowed_schemes") or cfg.allowed_schemes

    _apply(data.get("policy", {}), cfg.policy)
    _apply(data.get("http", {}), cfg.http)
    _apply(data.get("recon", {}), cfg.recon)

    llm = data.get("llm", {}) or {}
    llm_api = llm.get("api_key") or os.environ.get("OPENAI_API_KEY", "")
    if llm.get("base_url") and llm_api and llm.get("model"):
        cfg.llm = LLMConfig(
            base_url=llm["base_url"], api_key=llm_api, model=llm["model"],
            temperature=float(llm.get("temperature", 0.2)),
            max_tokens=int(llm.get("max_tokens", 1500)))

    cfg.proxies = data.get("proxies") or []
    cfg.tools = data.get("tools") or {}
    cfg.wordlists = data.get("wordlists") or {}
    cfg.auth = data.get("auth") or {}
    cfg.mailbox = data.get("mailbox") or {}
    cfg.captcha = data.get("captcha") or {}
    cfg.oob = data.get("oob") or {}
    cfg.workspace = data.get("workspace") or "workspace"
    cfg.dry_run = dry_run

    if cfg.root_domain not in cfg.scope_in:
        cfg.scope_in.append(cfg.root_domain)

    return cfg


def workspace_dir(cfg: Config) -> str:
    """Per-target workspace: <workspace>/<target_name>."""
    return os.path.join(cfg.workspace, cfg.target_name)
