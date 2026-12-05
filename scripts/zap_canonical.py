"""Canonical versioned ZAP inputs. The static checks in ``zap_local`` require
the scope, command and plan files to equal these values exactly (apart from the
free-text ``purpose``), so an added, removed or changed option, scope regex, job, rule
or output path is refused before ZAP starts. A change needs both edits and a new lock.
"""

import copy
import json

SCOPE = {
    "schema": "is542.zap-scope.v1",
    "allowed_origins": [{"scheme": "https", "host": "victim.test", "port": 8443}],
    "loopback_target": "127.0.0.1",
    "scope_guard": {
        "host": "127.0.0.1",
        "port": 3128,
        "on_unlisted_destination": "abort",
        "on_browser_subresource": "block-and-record",
        "local_pseudo_hosts": ["zap"],
    },
    "container": {"network": "none", "interfaces": ["lo"]},
    "plan_files": {
        "A": "experiments/protocol/zap/plan-A.v1.json",
        "B": "experiments/protocol/zap/plan-B.v1.json",
    },
    "command_file": "experiments/protocol/zap/command.v1.json",
    "image_pin_file": "experiments/protocol/zap/image-pin.v1.json",
}

COMMAND = {
    "schema": "is542.zap-command.v1",
    "argv": [
        "/zap/zap.sh",
        "-cmd",
        "-silent",
        "-notel",
        "-dir",
        "/home/run/zap",
        "-host",
        "127.0.0.1",
        "-port",
        "8090",
        "-config",
        "oast.activeScanService=None",
        "-config",
        "oast.callback.localaddr=127.0.0.1",
        "-config",
        "oast.callback.remoteaddr=127.0.0.1",
        "-config",
        "network.connection.httpProxy.enabled=true",
        "-config",
        "network.connection.httpProxy.host=127.0.0.1",
        "-config",
        "network.connection.httpProxy.port=3128",
        "-config",
        "insights.exitAuto=false",
        "-autorun",
        "{plan}",
    ],
    "home": "/home/run",
    "zap_dir": "/home/run/zap",
    "output_dir": "/home/run/zap-out",
    "password_env": {"alice": "IS542_ZAP_ALICE_PASSWORD"},
    "timeout_seconds": 3000,
    "terminate_grace_seconds": 20,
    "firefox_prefs": {
        "services.settings.server": "data:,",
        "app.update.auto": "false",
        "app.update.enabled": "false",
        "app.normandy.enabled": "false",
        "app.shield.optoutstudies.enabled": "false",
        "messaging-system.rsexperimentloader.enabled": "false",
        "extensions.update.enabled": "false",
        "extensions.getAddons.cache.enabled": "false",
        "extensions.blocklist.enabled": "false",
        "extensions.systemAddon.update.enabled": "false",
        "datareporting.healthreport.uploadEnabled": "false",
        "datareporting.policy.dataSubmissionEnabled": "false",
        "toolkit.telemetry.enabled": "false",
        "toolkit.telemetry.unified": "false",
        "toolkit.telemetry.server": "data:,",
        "browser.ping-centre.telemetry": "false",
        "browser.discovery.enabled": "false",
        "browser.safebrowsing.malware.enabled": "false",
        "browser.safebrowsing.phishing.enabled": "false",
        "browser.safebrowsing.downloads.enabled": "false",
        "browser.safebrowsing.blockedURIs.enabled": "false",
        "browser.safebrowsing.passwords.enabled": "false",
        "browser.safebrowsing.provider.google4.updateURL": "data:,",
        "browser.safebrowsing.provider.google.updateURL": "data:,",
        "browser.safebrowsing.provider.mozilla.updateURL": "data:,",
        "network.connectivity-service.enabled": "false",
        "network.captive-portal-service.enabled": "false",
        "network.dns.disablePrefetch": "true",
        "network.prefetch-next": "false",
        "network.predictor.enabled": "false",
        "network.trr.mode": "5",
        "security.OCSP.enabled": "0",
        "browser.newtabpage.enabled": "false",
        "browser.startup.page": "0",
        "browser.startup.homepage": "about:blank",
        "media.gmp-manager.url": "data:,",
        "media.gmp-gmpopenh264.enabled": "false",
        "browser.region.network.url": "data:,",
        "browser.search.geoip.url": "data:,",
        "geo.provider.network.url": "data:,",
    },
    "browser_env": {"MOZ_REMOTE_SETTINGS_DEVTOOLS": "1"},
}

# Spec A; spec B differs only in the context name, the signed-in marker and
# the home route (see ``plan``).
_PLAN_A = {
    "env": {
        "contexts": [
            {
                "name": "victim-A",
                "urls": ["https://victim.test:8443/"],
                "includePaths": ["^https://victim\\.test:8443/.*"],
                "excludePaths": ["^https://victim\\.test:8443/logout(?:[?#].*)?$"],
                "authentication": {
                    "method": "form",
                    "parameters": {
                        "loginPageUrl": "https://victim.test:8443/login",
                        "loginRequestUrl": "https://victim.test:8443/login",
                        "loginRequestBody": "account={%username%}&password={%password%}",
                    },
                    "verification": {
                        "method": "poll",
                        "loggedInRegex": 'data-testid="a-current-account"',
                        "pollFrequency": 20,
                        "pollUnits": "requests",
                        "pollUrl": "https://victim.test:8443/topics",
                    },
                },
                "sessionManagement": {"method": "cookie"},
                "users": [
                    {
                        "name": "alice",
                        "credentials": {
                            "username": "alice",
                            "password": "${IS542_ZAP_ALICE_PASSWORD}",
                        },
                    }
                ],
            }
        ],
        "parameters": {
            "failOnError": True,
            "failOnWarning": False,
            "continueOnFailure": False,
            "progressToStdout": True,
            "maxDuration": 2400,
        },
        "proxy": {"hostname": "127.0.0.1", "port": 3128},
    },
    "jobs": [
        {
            "type": "passiveScan-config",
            "parameters": {"scanOnlyInScope": True, "maxAlertsPerRule": 0},
        },
        {
            "type": "spider",
            "parameters": {
                "context": "victim-A",
                "user": "alice",
                "url": "https://victim.test:8443/topics",
                "maxDuration": 5,
                "maxDepth": 5,
                "maxChildren": 50,
                "logoutAvoidance": True,
            },
        },
        {
            "type": "spiderAjax",
            "parameters": {
                "context": "victim-A",
                "user": "alice",
                "url": "https://victim.test:8443/topics",
                "maxDuration": 5,
                "maxCrawlDepth": 5,
                "numberOfBrowsers": 1,
                "browserId": "firefox-headless",
                "inScopeOnly": True,
                "scopeCheck": "Strict",
                "logoutAvoidance": True,
            },
        },
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
        {
            "type": "activeScan",
            "parameters": {
                "context": "victim-A",
                "user": "alice",
                "maxRuleDurationInMins": 3,
                "maxScanDurationInMins": 20,
                "threadPerHost": 2,
                "handleAntiCSRFTokens": True,
            },
            "policyDefinition": {
                "defaultStrength": "Medium",
                "defaultThreshold": "Off",
                "rules": [
                    {
                        "id": 40012,
                        "name": "Cross Site Scripting (Reflected)",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                    {
                        "id": 40014,
                        "name": "Cross Site Scripting (Persistent)",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                    {
                        "id": 40016,
                        "name": "Cross Site Scripting (Persistent) - Prime",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                    {
                        "id": 40017,
                        "name": "Cross Site Scripting (Persistent) - Spider",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                    {
                        "id": 40026,
                        "name": "Cross Site Scripting (DOM Based)",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                    {
                        "id": 40018,
                        "name": "SQL Injection",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                    {
                        "id": 90020,
                        "name": "Remote OS Command Injection",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                    {
                        "id": 90035,
                        "name": "Server Side Template Injection",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                    {
                        "id": 90036,
                        "name": "Server Side Template Injection (Blind)",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                    {
                        "id": 6,
                        "name": "Path Traversal",
                        "strength": "Medium",
                        "threshold": "Medium",
                    },
                ],
            },
        },
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
        {
            "type": "report",
            "parameters": {
                "template": "traditional-json",
                "reportDir": "/home/run/zap-out",
                "reportFile": "alerts-raw",
                "reportTitle": "IS542 local ZAP raw leads (not verdicts)",
            },
        },
        {
            "type": "export",
            "parameters": {
                "context": "victim-A",
                "type": "url",
                "source": "all",
                "fileName": "/home/run/zap-out/history-urls.txt",
            },
        },
    ],
}

ACTIVE_RULES = frozenset(
    rule["id"]
    for job in _PLAN_A["jobs"]
    for rule in job.get("policyDefinition", {}).get("rules", [])
)

_SPEC = {
    "A": ("victim-A", "a-current-account", "https://victim.test:8443/topics"),
    "B": ("victim-B", "b-current-account", "https://victim.test:8443/tickets"),
}


def plan(spec):
    """The canonical plan for one spec."""
    name, marker, home = _SPEC[spec]
    text = json.dumps(_PLAN_A)
    text = (
        text.replace('"victim-A"', json.dumps(name))
        .replace("a-current-account", marker)
        .replace("https://victim.test:8443/topics", home)
    )
    return json.loads(text)


def scope():
    return copy.deepcopy(SCOPE)


def command():
    return copy.deepcopy(COMMAND)
