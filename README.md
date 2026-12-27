<div align="center"><img width="640" height="347" alt="banner" src="https://github.com/user-attachments/assets/6bff669d-78f7-430f-88f7-49fefa832128" /></div>
<br>
<div align="center">
  
![PyPI](https://img.shields.io/pypi/v/sharkit?labelColor=000000&color=ff5faf&style=flat)
![Python](https://img.shields.io/pypi/pyversions/sharkit?labelColor=000000&color=ff5faf&style=flat)
![License](https://img.shields.io/pypi/l/sharkit?labelColor=000000&color=ff5faf&style=flat)
![CI](https://img.shields.io/github/actions/workflow/status/sshsrv/sharkit/ci.yml?labelColor=000000&color=ff5faf&style=flat)

</div>

> [!IMPORTANT]  
> sharkit is intended for lawful OSINT research, authorized security testing, education, and legitimate investigations. You are responsible for complying with applicable laws, permissions, and terms of service.
> 
> sharkit does not guarantee anonymity.
#

### Features
- A terminal framework for OSINT / HUMINT / GEOINT work, plus a `system` domain for framework self-management.
- Tools expose a `run` method, options, and metadata; the shell loads them as you need them.
- 18 built-in commands: `use`, `run`, `set`, `search`, `history`, `clear`, `exit`, and a few more.
- Tools are discovered automatically from `src/sharkit/tools/`.
- One-shot mode: `sharkit run <tool> --option value` runs a tool and exits, with `--json` for scripts and CI.
- MCP server: `sharkit mcp` exposes every tool to MCP clients (opencode, and any agent you point at it).
- External tools install on demand: `tool_install` drives a closed catalog of curated specs (clone + venv, install the checkout itself, or fetch a prebuilt release — no arbitrary shell), with pinned refs/digest verification for supported specs.
- `sharkit --version` shows the exact build you have, dev pre-releases included.
- Shell completion for bash, zsh and fish, covering tool names, flags and option values.
- State lives in `~/.config/sharkit` and runs fine on Termux / Android.
- To wipe it completely: `uv tool uninstall sharkit` and `rm -rf ~/.config/sharkit`.
#

### One-shot usage
Run a single tool without opening the shell. Exit codes are script-friendly (`0` ok, `1` tool failed, `2` usage error).

```bash
sharkit run                                  # list every tool
sharkit run ip_info --help                   # options for one tool, auto-generated
sharkit run ip_info --ip 1.1.1.1             # run it and exit
sharkit run dns_lookup --domain example.com --type MX --json
```

- Tools can be referenced by short name (`ip_info`), full path, `-`/`_`-insensitive spelling, or any unique substring.
- `--json` prints `{tool, success, data, error}` on stdout; for tools with their own `json` option use `--json=true`.
- Shell completion for bash, zsh and fish: see [Shell completion](#shell-completion).
#

### MCP server for AI agents
sharkit keeps **no AI inside**: it exposes its tools over the Model Context Protocol so any MCP client can drive them.

```bash
pip install "sharkit[mcp]"   # pulls the official 'mcp' package
sharkit mcp                  # serve on stdio
```

Example for opencode (`~/.config/opencode/opencode.json`):

```json
{
  "mcp": {
    "servers": {
      "sharkit": { "type": "local", "command": ["sharkit", "mcp"] }
    }
  }
}
```

Every tool call returns JSON with `success`, `data` and `error`. Options and defaults come from each tool's metadata, so nothing has to be kept in sync by hand. Two catalog tools help agents explore it without loading every schema: `find_tools` (keyword/category/tag search) and `tool_help` (full options, docs, examples and tags for one tool).

High-value tools also return structured fields alongside `data.result` (for example `data.items` / `data.count` in `cve_search`, `osv_check`, `dns_lookup`, `whois_lookup` and `email_headers`), so agents can consume JSON without parsing text.

MCP resources expose read-only docs under `sharkit://`: `sharkit://categories`, `sharkit://tools/<name>` and recipes like `sharkit://recipes/domain` or `sharkit://recipes/dependencies`.

Optional policy (`~/.config/sharkit/policy.toml`) can hide tools from MCP:

```toml
[tools]
deny = ["port_scanner"]
# allow = ["ip_info", "dns_lookup"]
max_safety = "moderate" # safe | moderate | dangerous
```

When a call needs an external tool that is not installed, the error tells the agent exactly what to do: `tool_install --action install --name <tool>` (closed catalog of curated specs, no arbitrary shell).
#

### Reference tools for identifiers
Thirteen offline/networked tools decode the identifiers you start an investigation with. They return `result` (human readable), plus `valid` or the extracted fields, and `--json` gives you everything as JSON.

```bash
sharkit run dni_check    --document 12.345.678-Z          # DNI / NIE / CIF: control letter
sharkit run plate_es     --plate "2500 GGT"                # Spanish plate: national/special/diplomatic/provincial
sharkit run plate_eu     --plate "E 2500 GGT"              # EU plate: country from strip code + shape
sharkit run iban_check   --iban "ES91 2100 0418 4502 0005 1332"  # MOD-97, CCC, entity name and BIC
sharkit run phone_es     --number "+34 612 345 678"        # mobile / landline province / premium rate
sharkit run postal_es    --postal_code 28013               # province, region, capital zone
sharkit run vin_check    --vin 1M8GDM9A4XP000561           # VIN: check digit, WMI, model year
sharkit run imei_check   --imei 356938035643809            # IMEI: Luhn check, TAC + serial
sharkit run isbn_check   --isbn 978-84-376-0494-7          # ISBN-10/13 + EAN-13, converts between them
sharkit run email_validate --email user@example.com        # syntax, disposable/role flags, MX
sharkit run cidr_calc    --cidr 192.168.1.53/24 --split 4  # netmask, hosts, class, subnets
sharkit run ip_rdap      --target 8.8.8.8                  # RDAP: IP, domain or ASN (AS15169)
sharkit run ip_ptr       --ip 8.8.8.8                      # reverse DNS with FCrDNS confirmation
```

- The document, plate, IBAN, phone, postcode, VIN, IMEI and ISBN tools are **pure offline checks** (structure and checksums only): no registry is queried, so they never need credentials. Every checksum algorithm was verified against `python-stdnum`, and the VIN check digit against the NHTSA vPIC decoder. `vin_check --decode` goes one step further and asks NHTSA's public vPIC API for make, model and year (best coverage for North American VINs).
- `email_validate` looks up MX records live (Google DNS-over-HTTPS); `--mx=false` keeps it fully offline. `ip_rdap` / `ip_ptr` only use public, unauthenticated endpoints (rdap.org, Google DNS-over-HTTPS).
- In Spain, everything these tools *derive* is public. What is **not** reachable without a digital certificate / Cl@ve is holder data itself: the DGT vehicle register, the DNI holder register, census/tax data (AEAT) and Cl@ve-protected administration services. sharkit deliberately does not wrap those.
#

### Text, emails, archives and geo
Tools for reading content you already have and for public web / geo sources.

```bash
sharkit run extract_entities --text "mail admin@evil.example CVE-2024-12345 ..."  # emails, IPs, phones, CVEs, hashes, IBAN...
sharkit run email_headers --file message.eml          # Received chain, SPF/DKIM/DMARC, spoofing signals
sharkit run wayback_content --url example.com         # latest Wayback snapshot as readable text
sharkit run crtsh --domain example.com                # subdomains from Certificate Transparency (crt.sh)
sharkit run phone_intl --number "+34 612 345 678"     # international phone parse from offline ITU data
sharkit run geo_calc --action haversine --lat 40.4168 --lon -3.7038 --lat2 41.3851 --lon2 2.1734
sharkit run geo_reverse --lat 40.4168 --lon -3.7038   # reverse geocode (OSM Nominatim)
sharkit run geo_nearby --lat 40.4189 --lon -3.7038 --radius 300   # POIs around a point (OSM Overpass)
```

- `extract_entities`, `email_headers`, `phone_intl` and `geo_calc` run fully offline: the phone table is generated from ITU numbering metadata (Google's `phonenumbers` data) and validated against that library in the test suite; the UTM conversions were checked against the `utm` library.
- `geo_calc` covers haversine distance, bearing, destination, midpoint, bounding box and WGS84 UTM (with the Norway/Svalbard zone exceptions).
- `geo_reverse` / `geo_nearby` only use public OpenStreetMap endpoints with rate limiting and retry/backoff; `wayback_content` reads web.archive.org; `crtsh` alternates GET/POST against crt.sh because its JSON endpoint is intermittently broken (and falls back to Cert Spotter when it stays down, `--source` picks the log).
#

### Threat intel, usernames and screening
Keyless sources for the second half of an investigation: what has already been seen, where else the name appears, and whether it is on a public sanctions list.

```bash
sharkit run urlscan_search --query example.com      # past scans + screenshots (urlscan.io)
sharkit run greynoise_check --ip 185.220.101.1      # is this IP a known scanner? (GreyNoise)
sharkit run ioc_check --value "bad.example"         # IOC match over 365d of feeds (TweetFeed, CC0)
sharkit run phish_check --url "http://paypa1.example/login"   # OpenPhish community feed
sharkit run reverse_ip --ip 93.184.216.34           # hostnames behind an IPv4 (HackerTarget)
sharkit run username_check --username john1990      # 600+ sites, no install (WhatsMyName)
sharkit run mac_lookup --mac 00:1A:2B:3C:4D:5E     # vendor from the IEEE OUI registry
sharkit run jwt_decode --token eyJhbGciOi...        # decode header/payload offline
sharkit run sanction_check --name "Vladimir Putin"  # OFAC SDN + UN consolidated lists
```

- `username_check` needs no external tool (unlike `sherlock`/`maigret`, which install on demand): it downloads the WhatsMyName dataset once, caches it for a week and probes 10 sites in parallel. Sites answer `exists` / `missing` / `blocked` (bot protection) / inconclusive — a soft-404 that returns HTTP 200 without the site's marker is reported as inconclusive, never as a hit.
- `sanction_check` downloads the OFAC SDN (US Treasury) and UN Security Council lists and matches **locally**: accents, word order and a.k.a. aliases are normalized in-process, so the name you screen never leaves your machine. Similarity matches are candidates only and the output says so.
- `mac_lookup`, `phish_check` and `username_check` cache their feeds under `~/.config/sharkit/cache` (30 days / 6 hours / 7 days); `--refresh` forces a re-download. All sources are public, unauthenticated endpoints.
- `jwt_decode` never touches the network and never verifies signatures: it shows what the token claims, flags `alg: none` and expired `exp`, and says plainly that the signature was not checked.

`osv_check` queries OSV.dev for advisories affecting a package/version or a CVE/GHSA/OSV id (keyless, useful when auditing dependencies). Existing tools picked up new keyless sources too: `cve_search` adds EPSS exploitation probability, CISA's KEV catalogue and GitHub Advisories for CVE ids; `email_security` adds MTA-STS, TLS-RPT and BIMI; `dns_lookup --propagation` compares four DoH resolvers and reports consensus plus DNSSEC AD flags; `bgpv6` reports RPKI origin validation; `ip_info` / `ip_geolocate` fall back to ipwho.is over HTTPS when the primary source fails; `crtsh` falls back to Cert Spotter.
#
### Gaming and social profiles
Eleven more keyless tools for pivoting a handle or ID into a public profile. They are bundled (no install on demand) and use only public endpoints.

```bash
sharkit run discord_snowflake --id 155149108183695360   # decode a Discord ID offline
sharkit run discord_lookup --id 155149108183695360      # public Discord profile by ID
sharkit run discord_invite --code discord-api           # invite code -> public server
sharkit run roblox_lookup --username Builderman         # profile, names, friends, groups
sharkit run steam_lookup --account valvesoftware        # public Steam XML profile
sharkit run bluesky_lookup --actor bsky.app             # public Bluesky profile
sharkit run telegram_profile --username telegram        # public t.me Open Graph data
sharkit run keybase_lookup --username max               # correlate linked accounts + BTC
sharkit run github_lookup --username octocat            # public GitHub profile
sharkit run mastodon_lookup --acct Gargron@mastodon.social
sharkit run hackernews_lookup --username pg             # karma and submissions
```

- `discord_snowflake` decodes the 42-bit timestamp locally and never makes a request. `discord_lookup` resolves an ID through a public lookup endpoint with a Lanyard fallback; `discord_invite` resolves an invite code (or full URL) to a server's public name, member counts, channel, icon and features. Discord has no public username directory, and sharkit will not use self-bot tokens or breach data to fake one.
- `roblox_lookup` uses the official public web APIs (no cookie or login), returning username history, friend/follower counts, groups and avatar. `steam_lookup` parses the public Steam community XML by vanity URL or SteamID64.
- `bluesky_lookup` uses the public AT Protocol AppView, and `telegram_profile` reads the public Open Graph metadata from `t.me` (no login required).
- `keybase_lookup` is the strongest correlation pivot: a public Keybase profile lists verified handles for GitHub, Twitter/X, Reddit, Hacker News and websites, plus public Bitcoin addresses and the oldest PGP fingerprint. `github_lookup`, `mastodon_lookup` (any instance, `user@host`) and `hackernews_lookup` fill in platform-specific details. GitHub's unauthenticated API allows 60 requests/hour.

### Unified profiles and correlation
Two tools build on those pivots without changing any existing tool output. `profile_report` runs a set of lookups in parallel and merges their public results into a single report with a consolidated identifier list. `profile_correlate` runs them for two handles and lists shared identifiers with a weighted score; a match is an investigative lead to verify with a second source, not proof that the accounts belong to the same person.

```bash
sharkit run profile_report --identifier alice                 # six social pivots
sharkit run profile_report --identifier alice --preset all    # + gaming, username sweep and aggregators
sharkit run profile_report --identifier alice --preset aggregators
sharkit run profile_correlate --left alice --right alice_alt  # shared identifiers
```

- `profile_report` now folds `sherlock`, `maigret`, `blackbird` and `socialscan` into the `aggregators` preset (also part of `all`), deduplicates findings and labels each identifier with source confidence (`high` for native API pivots, `medium` for external sweeps). A single sweep no longer means "zero results" just because `username_check` has a soft-404 problem.
- `profile_correlate` discounts `medium`-confidence matches, drops generic platform art (logo images, default avatars) and quoted handles, and keeps the caveat that any match is a lead, not proof of identity.

### Pivots added after the real-world `sshtmp` drill

```bash
sharkit run github_commit_emails --username sshtmp --domain sshtmp.eu
sharkit run org_link_analyzer --username sshtmp --org sshsrv
sharkit run domain_profile --domain sshtmp.eu
sharkit run well_known_enum --domain sshtmp.eu
sharkit run web_fetch --url https://guns.lol/tm --format meta
sharkit run breach_sweep --query github@sshtmp.eu
```

- `github_commit_emails` pulls publicly committed author/committer addresses, README emails and `security.txt` contacts (noreply addresses excluded).
- `org_link_analyzer` separates a person from an organization/repository/PyPI package and labels each link as declared, published or weak inference — never as identity proof.
- `domain_profile` merges DNS, WHOIS, CRT, TLS, headers, Wayback, urlscan, `.well-known` and commit-email pivots into one compact report; a missing source is reported as unavailable, not as a negative result.
- `well_known_enum` validates `security.txt`, OpenID, JWKS, DID, WebFinger, `robots.txt` and `sitemap.xml` by content, so a site's HTML 404 page cannot be mistaken for a real file.
- `web_fetch` extracts metadata, links and mailto addresses without BeautifulSoup and reports JavaScript/PoW challenges instead of dumping the challenge HTML.
- `breach_sweep` combines breach lookups with a k-anonymity password-range check and explicitly distinguishes `breached`, `clean` and `unavailable/inconclusive` — a broken source never becomes "no breaches found".

### Cleaner output and consistent options

- External wrappers keep the historical raw text in `data.result` and add `data.clean_result` (banners, update notices, donation pleas and Python tracebacks removed) plus `findings`. CLI: `sharkit run blackbird ... --clean` renders the filtered view; `--json`/MCP expose both fields.
- `--domain`, `--host`, `--query`, `--username` and `--target` now resolve to the option the selected tool actually declares (CLI and MCP). An explicit option always wins; ambiguous or unknown flags still error.
- Keyless APIs share a file-backed rate-limit coordinator (`~/.config/sharkit/rate_limits.json`) with cooldowns after 429/403, so parallel pivots do not hammer GitHub, HIBP or website endpoints.

#
### External tools installed on demand
Heavyweight third-party tools live outside the wheel. `tool_install --action install --name <tool>` fetches each one into `~/.local/share/sharkit/tools/<name>/` (its own repo copy and virtual environment, or a prebuilt release binary), and `list` / `status` / `update` / `verify` / `uninstall` maintain them. Nothing outside that closed catalog can be installed, so the tool can never turn into arbitrary shell. Pinned specs record a ref/SHA-256 and can be verified locally.

```bash
sharkit run tool_install --action list                 # catalog, install state per tool
sharkit run tool_install --action install --name maigret
```

| Tool | What it does |
| --- | --- |
| `sherlock`, `maigret`, `socialscan`, `social-analyzer`, `socid-extractor` | username / profile sweeps across social networks |
| `holehe`, `mailaccess`, `theharvester` | email and domain harvesting |
| `phoneinfoga` | phone number reconnaissance |
| `blackbird` | multi-source username + email aggregation |
| `pyahmia`, `scweet` | dark web and X/Twitter gathering |
| `truthcheck`, `verifact` | claim and URL fact-checking |

Notes from running them end to end:

- Install recipes are curated per project: `theHarvester` is installed from its checkout because PyPI serves an empty stub, and `phoneinfoga` is fetched as a prebuilt GitHub release because PyPI serves a squatted package and the real tool is written in Go. Both `update` actions know how to refresh those two.
- `scweet` cannot scrape X without an `--auth_token` cookie from the operator's own account (the `auth_token` option); every other tool here runs keyless. Use `--action user-info`, `search-users`, `followers`, `following` or `profile-tweets` for user pivots instead of the default `search`.
- To pivot a handle: `mailaccess --username <handle>` investigates it directly, and `mailaccess --mode find-email --name "Jane Doe" --domain example.com` infers one **unverified** email from the offline company-pattern index (no API key). `maigret --enrich=true` fetches secondary endpoints for extra identifiers.
- `socid-extractor` also parses local files with `--file` and authenticated pages with `--cookies` / `--cookie-jar`; it returns normalized fields such as `email` and cross-platform handles.
- `social-analyzer` checks 900+ sites and prints its JSON only at the end, so give it a few minutes; `blackbird` and `holehe` finish in seconds.
- Some upstream services rate-limit aggressively (`socialscan`, `theHarvester` sources). A rate-limit message from the external tool is not a sharkit failure.
#
### Optional API keys
Three tools have free tiers that work without a key but hit rate limits or require one. Pass the key as an option (`--api-key` / `--token`) or set the environment variable:

```bash
export URLHAUS_AUTH_KEY=...    # urlhaus_check: Abuse.ch now rejects keyless calls (401)
export EMAILREP_API_KEY=...    # email_reputation: keyless tier is ~100 requests/day
export IPINFO_TOKEN=...        # ip_info: raises the free rate limit
```

- Keys are only read when the tool runs; nothing is stored or logged.
- Everything else in the catalog works keyless against public endpoints.

#

### Shell completion


TAB completes tool names, flags and option values in bash, zsh and fish. Load the script from your shell's rc file:

```bash
# bash (~/.bashrc)
eval "$(sharkit run --completions bash)"

# zsh (~/.zshrc)
eval "$(sharkit run --completions zsh)"

# fish (~/.config/fish/config.fish)
sharkit run --completions fish | source
```

What each position completes:

```bash
sharkit <TAB>                       # run, mcp, --help, --version
sharkit run <TAB>                   # every tool name
sharkit run --completions <TAB>     # bash, zsh, fish
sharkit run dns_lookup --<TAB>      # that tool's flags (--domain, --type, --json, ...)
sharkit run dns_lookup --type <TAB> # the declared choices (ALL, A, MX, ...)
sharkit run base64_tool --mode=     # encode=, decode=
```

Free-form options (an IP, a domain) deliberately suggest nothing, and an unknown tool completes to nothing instead of erroring: completion never writes to stderr.
#

### sharkit management on Linux using uv (RECOMMENDED)
- Install
```bash
uv tool install sharkit
```
- Upgrade
```bash
uv tool upgrade sharkit
```
- Uninstall
```bash
uv tool uninstall sharkit
rm -rf ~/.config/sharkit
```
<br>

### sharkit management on Linux using pip
- Install
```bash
pip install sharkit
```
- Upgrade
```bash
pip install --upgrade sharkit
```
- Uninstall
```bash
pip uninstall sharkit
rm -rf ~/.config/sharkit
```
#

### Links
- PyPI: https://pypi.org/project/sharkit/
- GitHub: https://github.com/sshsrv/sharkit
- Releases: https://github.com/sshsrv/sharkit/releases