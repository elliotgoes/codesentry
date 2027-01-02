# rules_tokens.py
# Tokens of known services (CS-SEC-026 to 091). Each format opens with a text of its own ("pypi-",
# "hvs."), so the token is found whatever the variable is called, in any file.

import re

from .rules_db import make_rule, is_placeholder

_TEST_MODE = re.compile(r"(?i)[_-]test(?=[_-])")  # shippo_test_..., FLWSECK_TEST-...: a mode, not a hint


_WORDS = re.compile(r"[a-z_.-]+|[A-Z_.-]+")  # glft-navigation-sidebar-item: no digit, a single case


def _looks_random(m: "re.Match") -> bool:
    """Drops names, and tokens written to show the format: "glsa_xxxxxxxx...", "dapi00000000..."."""
    token = m.group("secret")
    return (len(set(token[-20:])) >= 8 and not _WORDS.fullmatch(token[-20:])
            and not is_placeholder(_TEST_MODE.sub("", token)))


# (number, what it is, leading characters to show, regex, where to revoke it)
_TOKENS = [
    # ---- package registries: whoever has one of these publishes as you
    ("026", "PyPI API token", 5, r"pypi-AgE[IN][\w-]{50,}", "your account on pypi.org"),
    ("027", "RubyGems API key", 9, r"rubygems_[0-9a-f]{48}", "your account on rubygems.org"),
    ("028", "Docker Hub access token", 9, r"dckr_(?:pat|oat)_[\w-]{27,}", "Docker Hub"),
    ("029", "crates.io API token", 3, r"cio[A-Za-z0-9]{32}", "your account on crates.io"),
    ("030", "Clojars deploy token", 8, r"CLOJARS_[A-Za-z0-9]{60}", "your account on clojars.org"),
    ("031", "NuGet API key", 3, r"oy2[a-z0-9]{43}", "your account on nuget.org"),
    ("032", "Artifactory key", 4, r"AKCp[A-Za-z0-9]{69}|cmVmd[A-Za-z0-9]{59}", "Artifactory"),
    # ---- monitoring
    ("033", "Grafana token", 3, r"glsa_[A-Za-z0-9]{32}_[0-9A-Fa-f]{8}|glc_[A-Za-z0-9+/]{32,400}={0,3}"
                                r"|eyJrIjoi[A-Za-z0-9+/]{40,400}={0,3}", "Grafana"),
    ("034", "New Relic key", 4, r"NRAK-[A-Z0-9]{27}|NR(?:AA|II|IQ)-[\w-]{27,}", "New Relic"),
    ("035", "Sentry token", 6, r"sntrys_eyJ[\w+/=-]{40,}|sntryu_[0-9a-f]{64}", "Sentry"),
    ("036", "Dynatrace token", 6, r"dt0[a-z]\d\d\.[A-Z0-9]{24}\.[A-Z0-9]{64}", "Dynatrace"),
    # ---- cloud and hosting
    ("037", "HashiCorp Vault token", 4, r"hv[bsr]\.[\w-]{24,}", "Vault"),
    ("038", "Terraform Cloud token", 0, r"[A-Za-z0-9]{14}\.atlasv1\.[\w-]{60,}", "HCP Terraform"),
    ("039", "Databricks token", 4, r"dapi[0-9a-f]{32}(?:-\d)?", "Databricks"),
    ("040", "Pulumi access token", 4, r"pul-[0-9a-f]{40}", "Pulumi Cloud"),
    ("041", "PlanetScale credential", 7, r"pscale_(?:tkn|pw|oauth)_[\w=.-]{32,}", "PlanetScale"),
    ("042", "Supabase secret key", 3, r"sbp_[0-9a-f]{40}|sb_secret_[\w-]{20,}", "Supabase"),
    ("043", "Fly.io access token", 2, r"fo1_[\w-]{43}|fm1[ar]_[A-Za-z0-9+/]{100,}={0,3}"
                                      r"|fm2_[A-Za-z0-9+/]{100,}={0,3}", "Fly.io"),
    ("044", "Netlify access token", 4, r"nfp_[A-Za-z0-9]{36,}", "Netlify"),
    ("045", "Heroku API key", 5, r"HRKU-[\w-]{36,}", "Heroku"),
    ("046", "Doppler token", 5, r"dp\.(?:pt|ct|sa|scim|audit|st(?:\.[\w-]{1,40})?)\.[A-Za-z0-9]{40,}", "Doppler"),
    ("047", "Alibaba Cloud access key", 4, r"LTAI[A-Za-z0-9]{12,20}", "the RAM console of Alibaba Cloud"),
    ("048", "Microsoft Entra client secret", 0, r"[\w.~-]{3}\dQ~[\w.~-]{31,34}", "Microsoft Entra ID"),
    ("049", "Google OAuth token", 4, r"ya29\.[\w-]{50,}|1//0[\w-]{40,}", "the Google account or Cloud project"),
    ("050", "Cloudflare Origin CA key", 5, r"v1\.0-[0-9a-f]{24}-[0-9a-f]{146}", "Cloudflare"),
    ("051", "OpenShift token", 7, r"sha256~[\w-]{43}", "the OpenShift cluster"),
    ("052", "Tailscale key", 6, r"tskey-(?:api|auth|client|scim|webhook)-[A-Za-z0-9]{8,}-[A-Za-z0-9]{20,}", "Tailscale"),
    ("053", "Scalingo token", 6, r"tk-us-[\w-]{48}", "Scalingo"),
    ("054", "ClickHouse Cloud key", 4, r"4b1d[A-Za-z0-9]{38}", "ClickHouse Cloud"),
    # ---- build and deploy
    ("055", "Harness API key", 4, r"[ps]at\.[\w-]{22}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{20}", "Harness"),
    ("056", "Octopus Deploy API key", 4, r"API-[A-Z0-9]{25,26}", "Octopus Deploy"),
    ("057", "CircleCI token", 7, r"CCI(?:PAT|PRJ)_[A-Za-z0-9]{22}_[0-9a-f]{40}", "CircleCI"),
    ("058", "Prefect API key", 4, r"pn[ub]_[A-Za-z0-9]{36}", "Prefect Cloud"),
    ("059", "SonarQube token", 4, r"sq[apu]_[0-9a-f]{40}", "SonarQube"),
    ("060", "Infracost API key", 4, r"ico-[A-Za-z0-9]{32}", "Infracost"),
    # ---- payments and shipping
    ("061", "Square access token", 4, r"EAAA[\w-]{60}|sq0(?:atp-[\w-]{22}|csp-[\w-]{43})", "Square"),
    ("062", "Webhook signing secret", 6, r"whsec_[A-Za-z0-9+/=]{32,}", "the service that sends the webhook (Stripe, Svix)"),
    ("063", "Braintree access token", 13, r"access_token\$(?:production|sandbox)\$[0-9a-z]{16}\$[0-9a-f]{32}", "Braintree"),
    ("064", "Mercado Pago access token", 8, r"APP_USR-\d{6,}-\d{6}-[0-9a-f]{32}-\d{4,}", "Mercado Pago"),
    ("065", "Flutterwave secret key", 7, r"FLWSECK(?:_TEST)?-?[0-9a-f]{12,32}(?:-X)?", "Flutterwave"),
    ("066", "EasyPost API key", 4, r"EZ[AT]K[A-Za-z0-9]{54}", "EasyPost"),
    ("067", "Shippo API token", 7, r"shippo_(?:live|test)_[0-9a-fA-F]{40}", "Shippo"),
    ("068", "Duffel API token", 7, r"duffel_(?:live|test)_[\w=-]{43}", "Duffel"),
    # ---- work apps, mail and social
    ("069", "Airtable token", 3, r"pat[A-Za-z0-9]{14}\.[0-9a-f]{64}", "Airtable"),
    ("070", "Atlassian token", 4, r"AT[AC]TT3[\w=-]{60,}|ATBB[A-Za-z0-9]{28,}", "Atlassian"),
    ("071", "Notion token", 4, r"ntn_\d{11}[A-Za-z0-9]{35}", "Notion"),
    ("072", "Linear API key", 4, r"lin_(?:api|oauth)_[A-Za-z0-9]{40,64}", "Linear"),
    ("073", "Postman API key", 5, r"PMAK-[0-9a-f]{24}-[0-9a-f]{34}", "Postman"),
    ("074", "Figma token", 5, r"figd_[\w-]{40,}", "Figma"),
    ("075", "Contentful token", 6, r"CFPAT-[\w-]{43}", "Contentful"),
    ("076", "Mailgun API key", 4, r"key-[0-9a-f]{32}", "Mailgun"),
    ("077", "Mailchimp API key", 0, r"[0-9a-f]{32}-us\d{1,2}", "Mailchimp"),
    ("078", "Brevo API key", 2, r"xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16}|xsmtpsib-[0-9a-f]{64}-[A-Za-z0-9]{16}", "Brevo"),
    ("079", "Meta access token", 3, r"EAA[A-Za-z0-9]{100,}", "Meta for Developers"),
    ("080", "Mapbox secret token", 3, r"sk\.eyJ[\w-]{20,}\.[\w-]{20,}", "Mapbox"),
    ("081", "Adobe client secret", 4, r"p8e-[A-Za-z0-9]{32}", "the Adobe Developer Console"),
    ("082", "ReadMe API key", 5, r"rdme_[a-z0-9]{70}", "ReadMe"),
    ("083", "Frame.io token", 6, r"fio-u-[\w=-]{64}", "Frame.io"),
    ("084", "42 client secret", 7, r"s-s4t2(?:ud|af)-[0-9a-f]{64}", "the 42 intranet"),
    ("085", "SettleMint access token", 3, r"sm_[aps]at_[A-Za-z0-9]{16}", "SettleMint"),
    # ---- keys that open other keys
    ("086", "1Password secret", 2, r"ops_eyJ[A-Za-z0-9+/]{200,}={0,3}|A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})"
                                   r"(?:-[A-Z0-9]{5}){3}", "1Password"),
    ("087", "age secret key", 14, r"AGE-SECRET-KEY-1[A-Z0-9]{58}", "every file encrypted for it: encrypt them again"),
    # ---- more formats of the services that rules 004, 012 and 018 know
    ("088", "GitLab deploy, runner or CI token", 5,
     r"gl(?:dt|rtr?|ft|soat|cbt|ptt|imt|agent|oas|ffct)-[\w.-]{20,}|GR1348941[\w-]{20,}", "GitLab"),
    ("089", "Slack app token", 4, r"xapp-\d-[A-Z0-9]{6,}-\d{6,}-[0-9a-f]{32,}", "the settings of the Slack app"),
    ("090", "AI service API key", 3,
     r"pplx-[A-Za-z0-9]{48}|gsk_[A-Za-z0-9]{52}|r8_[A-Za-z0-9]{37}|xai-[A-Za-z0-9]{70,}|sk-or-v1-[0-9a-f]{64}"
     r"|nvapi-[\w-]{60,}|api_org_[A-Za-z]{34}|lsv2_[ps][tk]_[0-9a-f]{32}_[0-9a-f]{10}|ABSK[A-Za-z0-9+/]{100,}={0,2}"
     r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}", "the account of the service"),
    ("091", "Docker Swarm join token", 7, r"SWMTKN-1-[0-9a-z]{50}-[0-9a-z]{25}", "the swarm (docker swarm join-token --rotate)"),
]

TOKEN_RULES = [
    make_rule(f"CS-SEC-{number}", name, "HIGH", "CWE-798",
              rf"(?<![A-Za-z0-9_])(?P<secret>{regex})(?![A-Za-z0-9])",
              f"Revoke it in {where} and load the new one from the environment or a secret manager.",
              True, check=_looks_random, reveal=reveal)
    for number, name, reveal, regex, where in _TOKENS
]
