# Godsent-s-toolkit
a toolkit still in development for my cyber security journey
Godsent Omezurike Toolkit (GOT)
A modular security toolkit CLI, built as a core shell that future modules
plug into — phishing-indicator checker, OSINT lookups, AI vulnerability
explainer, etc.
Install (editable, for development)
```bash
cd godsent-toolkit
pip install -e .
```
This registers a `got` command on your PATH (via the `[project.scripts]`
entry point in `pyproject.toml`).
Usage
```bash
got --help
got sysinfo
got --format json sysinfo
got doctor          # shows version + which modules are loaded
got -v sysinfo      # verbose/debug logging

# Phishing-indicator checker
got phish-check --url "http://paypa1-secure-login.xyz/verify"
got phish-check --email-file suspicious.eml

# OSINT lookups
got osint username johndoe
got osint email someone@mailinator.com
got osint phone "+2348012345678"

# AI vulnerability explainer — needs YOUR OWN Anthropic API key:
export ANTHROPIC_API_KEY=sk-ant-...
got vuln-explain --cve CVE-2021-44228
got vuln-explain --snippet-file login.py
got vuln-explain --description "SQL query built with an f-string from user input"
```
Honest limits worth knowing
OSINT username probes make real HTTP requests to each platform.
Many platforms (Instagram, X, Reddit, ...) rate-limit or block
scripted requests outright — a result of `unknown` means the probe
was blocked, not that the account doesn't exist. GitHub tends to be
the most reliable of the bundled platforms.
OSINT email checks are format validation + a local disposable-
domain list only. No live mailbox verification, no breach-database
lookup (that needs a paid API and your own key).
OSINT phone checks are fully offline (the `phonenumbers`
library's bundled numbering-plan data) — no live carrier/line
lookup against a service.
Phishing email checks read the `Authentication-Results` header
your mail server already added, rather than re-doing SPF/DKIM/DMARC
validation itself.
vuln-explain calls the real Anthropic API with your own key.
For a bare CVE ID it is NOT a live CVE-database lookup — it asks
the model to explain the vulnerability class, and the output says
so explicitly.
Project layout
```
godsent_toolkit/
    __init__.py       # version string
    cli.py            # root `got` command group; wires everything together
    config.py         # merges defaults -> ~/.godsent_toolkit/config.yaml
                       #   -> ./godsent_toolkit.yaml -> --config flag
    logger.py         # shared logging (console + ~/.godsent_toolkit/logs/)
    output.py         # shared table/json/csv rendering (rich-based)
    findings.py       # shared Finding/score primitives used by phishing + osint
    phishing_lib.py   # phishing-indicator analysis logic
    osint_lib.py       # username/email/phone OSINT checks
    vuln_lib.py        # vulnerability-explainer prompt building + API call
    commands/
        __init__.py       # plugin discovery: auto-registers every module here
        sysinfo.py         # example/demo module proving the pattern end-to-end
        phishing.py        # `got phish-check`
        osint.py            # `got osint username|email|phone`
        vuln_explainer.py   # `got vuln-explain`
```
Adding a new module (e.g. phishing checker)
Create `godsent_toolkit/commands/phishing.py`.
Define a `register(cli_group)` function that attaches a `@cli_group.command(...)`.
That's it — `cli.py` never needs to change. `commands/__init__.py` finds
and registers every module in the folder automatically, and `got doctor`
will list it once it's in place.
Each module should:
Pull its own config section via `config.get_section(cfg, "section_name")`
Get its own logger via `logger.get_logger("module_name")`
Render results via `output.render(rows, fmt=...)` so every module's output
looks and behaves the same way (table / json / csv)
Config
Defaults live in `config.py`. Override them in `~/.godsent_toolkit/config.yaml`
(user-wide) or `./godsent_toolkit.yaml` (per-project), e.g.:
```yaml
i'll add more things soon
general:
  output_format: json
phishing:
  suspicious_tlds: [".zip", ".mov", ".xyz", ".top", ".click"]
```
