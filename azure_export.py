#!/usr/bin/env python3
"""
azure_export.py - Export every resource (full JSON + CSV + connectivity map) from
one or more Azure resource groups so the environment can be rebuilt later.

Covers (generic - everything in the RG is exported, nothing is hard-coded by name):
  App Gateway, WAF policy, Public IP, Private Endpoints, NICs, Private DNS zones
  (+ all record sets + VNet links), App Service + Plan (+ config), MySQL Flexible
  Server (+ databases, server parameters, firewall, AAD admins), Storage Account
  (+ containers, shares, queues, tables), Azure OpenAI / AI Foundry (+ model
  deployments, content filters, projects, connections), Container Registry, Key Vault
  (+ secret/key NAMES only), Log Analytics, Managed Identities, NSGs, VNet/Subnets,
  Action Groups / alert rules, Resource Group (+ locks, RBAC), diagnostic settings,
  role assignments, the official ARM export template, and a connectivity map.

Auth : DefaultAzureCredential  (just run `az login` first)
Needs: pip install azure-identity requests
Rights: Reader on the RG is enough for everything except secrets (--include-secrets):
          - App Service settings: Contributor / Website Contributor on the app
          - Key Vault values: data-plane access (role "Key Vault Secrets User" or an access
            policy with Get+List secrets) and network access to the vault (firewall/private
            endpoint may block you if you run this from outside the VNet)

Usage:
  python azure_export.py --subscription <SUB_ID> --uat-rg rg-uat --prod-rg rg-prod
  python azure_export.py --uat-sub <SUB1> --uat-rg rg-uat --prod-sub <SUB2> --prod-rg rg-prod
  python azure_export.py --subscription <SUB_ID> --env uat --uat-rg rg-uat
"""
import argparse
import copy
import csv
import json
import re
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import requests
from azure.identity import DefaultAzureCredential

ARM = "https://management.azure.com"
MASK = "***MASKED***"
KV_SCOPE = "https://vault.azure.net/.default"

# ---- OPTIONAL: fill these in to run without any arguments:  python azure_export.py --include-secrets
DEFAULT_SUBSCRIPTION = ""     # subscription id (used for both UAT and Prod)
DEFAULT_UAT_SUB = ""          # only if UAT is in a different subscription
DEFAULT_PROD_SUB = ""         # only if Prod is in a different subscription
DEFAULT_UAT_RG = ""           # <-- UAT resource group name
DEFAULT_PROD_RG = ""          # <-- Prod resource group name

# --------------------------------------------------------------------------------------
# Child / sub-resource collections that a plain "GET resource" does not return.
# (url suffix, resource-type used to look up api-version, method)
# --------------------------------------------------------------------------------------
CHILDREN = {
    "microsoft.dbformysql/flexibleservers": [
        ("databases", "flexibleServers/databases", "list"),
        ("configurations", "flexibleServers/configurations", "list"),
        ("firewallRules", "flexibleServers/firewallRules", "list"),
        ("administrators", "flexibleServers/administrators", "list"),
    ],
    "microsoft.cognitiveservices/accounts": [
        ("deployments", "accounts/deployments", "list"),          # models, versions, capacity
        ("raiPolicies", "accounts/raiPolicies", "list"),          # content filters
        ("raiBlocklists", "accounts/raiBlocklists", "list"),
        ("projects", "accounts/projects", "list"),                # Foundry projects
        ("connections", "accounts/connections", "list"),
        ("commitmentPlans", "accounts/commitmentPlans", "list"),
        ("capabilityHosts", "accounts/capabilityHosts", "list"),
        ("privateEndpointConnections", "accounts/privateEndpointConnections", "list"),
    ],
    "microsoft.machinelearningservices/workspaces": [          # Foundry hub-based
        ("connections", "workspaces/connections", "list"),
        ("computes", "workspaces/computes", "list"),
        ("datastores", "workspaces/datastores", "list"),
        ("onlineEndpoints", "workspaces/onlineEndpoints", "list"),
        ("serverlessEndpoints", "workspaces/serverlessEndpoints", "list"),
    ],
    "microsoft.storage/storageaccounts": [
        ("blobServices", "storageAccounts/blobServices", "list"),
        ("blobServices/default/containers", "storageAccounts/blobServices/containers", "list"),
        ("fileServices", "storageAccounts/fileServices", "list"),
        ("fileServices/default/shares", "storageAccounts/fileServices/shares", "list"),
        ("queueServices/default/queues", "storageAccounts/queueServices/queues", "list"),
        ("tableServices/default/tables", "storageAccounts/tableServices/tables", "list"),
        ("privateEndpointConnections", "storageAccounts/privateEndpointConnections", "list"),
    ],
    "microsoft.containerregistry/registries": [
        ("replications", "registries/replications", "list"),
        ("webhooks", "registries/webhooks", "list"),
        ("scopeMaps", "registries/scopeMaps", "list"),
        ("tokens", "registries/tokens", "list"),
        ("privateEndpointConnections", "registries/privateEndpointConnections", "list"),
    ],
    "microsoft.keyvault/vaults": [                              # names/metadata only, never values
        ("secrets", "vaults/secrets", "list"),
        ("keys", "vaults/keys", "list"),
        ("privateEndpointConnections", "vaults/privateEndpointConnections", "list"),
    ],
    "microsoft.web/sites": [
        ("config/web", "sites/config", "get"),
        ("config/appsettings/list", "sites/config", "post"),          # masked unless --include-secrets
        ("config/connectionstrings/list", "sites/config", "post"),    # masked unless --include-secrets
        ("config/authsettingsV2/list", "sites/config", "post"),
        ("config/logs", "sites/config", "get"),
        ("config/slotConfigNames", "sites/config", "get"),
        ("hostNameBindings", "sites/hostNameBindings", "list"),
        ("slots", "sites/slots", "list"),
        ("networkConfig/virtualNetwork", "sites/networkConfig", "get"),
        ("privateEndpointConnections", "sites/privateEndpointConnections", "list"),
    ],
    "microsoft.network/privateendpoints": [
        ("privateDnsZoneGroups", "privateEndpoints/privateDnsZoneGroups", "list"),
    ],
    "microsoft.network/privatednszones": [
        ("ALL", "privateDnsZones/ALL", "list"),                       # every record set (A, CNAME, ...)
        ("virtualNetworkLinks", "privateDnsZones/virtualNetworkLinks", "list"),
    ],
    "microsoft.network/virtualnetworks": [
        ("subnets", "virtualNetworks/subnets", "list"),
        ("virtualNetworkPeerings", "virtualNetworks/virtualNetworkPeerings", "list"),
    ],
    "microsoft.network/networksecuritygroups": [
        ("securityRules", "networkSecurityGroups/securityRules", "list"),
        ("defaultSecurityRules", "networkSecurityGroups/defaultSecurityRules", "list"),
    ],
    "microsoft.operationalinsights/workspaces": [
        ("tables", "workspaces/tables", "list"),
        ("savedSearches", "workspaces/savedSearches", "list"),
        ("linkedServices", "workspaces/linkedServices", "list"),
    ],
    "microsoft.managedidentity/userassignedidentities": [
        ("federatedIdentityCredentials", "userAssignedIdentities/federatedIdentityCredentials", "list"),
    ],
}

# What you said should exist: type -> (minimum count, environments it applies to)
EXPECTED = {
    "Microsoft.Network/applicationGateways": (1, {"uat"}),
    "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies": (1, {"uat"}),
    "Microsoft.Network/publicIPAddresses": (1, {"uat"}),
    "Microsoft.Network/privateEndpoints": (3, {"uat", "prod"}),
    "Microsoft.Network/networkInterfaces": (3, {"uat", "prod"}),
    "Microsoft.Network/privateDnsZones": (3, {"uat", "prod"}),
    "Microsoft.Web/sites": (1, {"uat", "prod"}),
    "Microsoft.Web/serverfarms": (1, {"uat", "prod"}),
    "Microsoft.DBforMySQL/flexibleServers": (1, {"uat", "prod"}),
    "Microsoft.Storage/storageAccounts": (1, {"uat", "prod"}),
    "Microsoft.CognitiveServices/accounts": (1, {"uat", "prod"}),
    "Microsoft.ContainerRegistry/registries": (1, {"uat", "prod"}),
    "Microsoft.KeyVault/vaults": (1, {"uat", "prod"}),
    "Microsoft.OperationalInsights/workspaces": (1, {"uat", "prod"}),
    "Microsoft.ManagedIdentity/userAssignedIdentities": (1, {"uat", "prod"}),
    "Microsoft.Network/networkSecurityGroups": (1, {"uat", "prod"}),
    "Microsoft.Network/virtualNetworks": (1, {"uat", "prod"}),
    "Microsoft.Insights/actionGroups": (1, {"uat", "prod"}),
}

ARM_ID_RE = re.compile(
    r"/subscriptions/[0-9a-f-]{36}/resourcegroups/[^/\s\"']+/providers/[A-Za-z0-9.]+(?:/[A-Za-z0-9_.\-]+)+",
    re.I,
)
HOST_RE = re.compile(
    r"([a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.(?:azurewebsites\.net|azurecr\.io|vault\.azure\.net|"
    r"openai\.azure\.com|cognitiveservices\.azure\.com|services\.ai\.azure\.com|"
    r"(?:blob|file|queue|table|dfs)\.core\.windows\.net|mysql\.database\.azure\.com))",
    re.I,
)


class ArmError(Exception):
    def __init__(self, status, url, text):
        super().__init__(f"{status} {url} {text[:300]}")
        self.status = status


class Arm:
    def __init__(self):
        self.cred = DefaultAzureCredential()
        self.sess = requests.Session()
        self._tokens = {}
        self.providers = {}
        self.errors = []

    def token(self, scope=ARM + "/.default"):
        tok, exp = self._tokens.get(scope, (None, 0))
        if not tok or time.time() > exp - 300:
            t = self.cred.get_token(scope)
            tok, exp = t.token, t.expires_on
            self._tokens[scope] = (tok, exp)
        return tok

    def request(self, method, url, params=None, body=None, scope=ARM + "/.default"):
        if url.startswith("/"):
            url = ARM + url
        r = None
        for attempt in range(6):
            r = self.sess.request(method, url, params=params, json=body, timeout=120,
                                  headers={"Authorization": "Bearer " + self.token(scope)})
            if r.status_code in (429, 500, 502, 503, 504):
                time.sleep(int(r.headers.get("Retry-After", 2 ** attempt)))
                continue
            break
        return r

    def _ok(self, r, url):
        if r.status_code >= 400:
            raise ArmError(r.status_code, url, r.text)
        return r.json() if r.text else {}

    def get(self, url, api):
        return self._ok(self.request("GET", url, {"api-version": api}), url)

    def post(self, url, api, body=None):
        return self._ok(self.request("POST", url, {"api-version": api}, body or {}), url)

    def list(self, url, api, extra=None):
        items, params = [], {"api-version": api, **(extra or {})}
        while url:
            data = self._ok(self.request("GET", url, params), url)
            items += data.get("value", [])
            url, params = data.get("nextLink"), None
        return items

    def api_version(self, sub, rtype):
        ns, _, rest = rtype.partition("/")
        k = ns.lower()
        if k not in self.providers:
            try:
                d = self.get(f"/subscriptions/{sub}/providers/{ns}", "2021-04-01")
                self.providers[k] = {x["resourceType"].lower(): x.get("apiVersions", [])
                                     for x in d.get("resourceTypes", [])}
            except ArmError:
                self.providers[k] = {}
        versions = self.providers[k].get(rest.lower(), [])
        stable = [v for v in versions if "preview" not in v.lower()]
        return (stable or versions or [None])[0]

    def note(self, where, err):
        self.errors.append({"where": where, "error": str(err)})


# --------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------
def safe(s):
    return re.sub(r"[^\w.\-]+", "_", s)


def flatten(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from flatten(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        if not obj:
            yield prefix, "[]"
        for i, v in enumerate(obj):
            yield from flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def mask_settings(data):
    props = data.get("properties") if isinstance(data, dict) else None
    if isinstance(props, dict):
        for k, v in list(props.items()):
            if isinstance(v, dict) and "value" in v:
                v["value"] = MASK
            else:
                props[k] = MASK


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, default=str), encoding="utf-8")


def write_csv(path, rows, fields=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    if fields is None:
        fields = []
        for r in rows:
            for k in r:
                if k not in fields:
                    fields.append(k)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in r.items()})


# --------------------------------------------------------------------------------------
# fetching
# --------------------------------------------------------------------------------------
def collect_settings(rows, app, slot, suffix, data):
    kind = "connectionstring" if "connectionstrings" in suffix else "appsetting"
    for k, v in (data.get("properties") or {}).items():
        if isinstance(v, dict):
            rows.append({"source": "appservice", "resource": app, "slot": slot, "kind": kind,
                         "name": k, "value": v.get("value"), "type": v.get("type")})
        else:
            rows.append({"source": "appservice", "resource": app, "slot": slot, "kind": kind,
                         "name": k, "value": v, "type": ""})


def fetch_kv_secret_values(arm, res, rows):
    """Key Vault DATA-plane: reads the current value of every secret."""
    uri = ((res.get("properties") or {}).get("vaultUri") or "").rstrip("/")
    if not uri:
        return

    def kv_get(url):
        params = None if "api-version" in url else {"api-version": "7.4"}
        return arm._ok(arm.request("GET", url, params, scope=KV_SCOPE), url)

    try:
        items, url = [], f"{uri}/secrets"
        while url:
            d = kv_get(url)
            items += d.get("value", [])
            url = d.get("nextLink")
    except Exception as e:
        arm.note(f"{uri}/secrets (list)", f"{e}  -> need Get/List secret access and network access to the vault")
        return
    for it in items:
        name = it["id"].rsplit("/", 1)[-1]
        try:
            d = kv_get(f"{uri}/secrets/{name}")
            attrs = d.get("attributes") or {}
            rows.append({"source": "keyvault", "resource": res["name"], "slot": "", "kind": "secret",
                         "name": name, "value": d.get("value"), "type": d.get("contentType"),
                         "enabled": attrs.get("enabled"), "expires": attrs.get("exp"),
                         "tags": json.dumps(d.get("tags") or {}), "managed_by_certificate": bool(d.get("managed"))})
        except Exception as e:
            arm.note(f"{uri}/secrets/{name}", e)


def fetch_children(arm, sub, res, include_secrets, raw_scan, secrets_out):
    out = {}
    spec = CHILDREN.get(res["type"].lower(), [])
    if not spec:
        return out
    ns = res["type"].split("/")[0]
    parent_api = arm.api_version(sub, res["type"])
    for suffix, ctype, method in spec:
        api = arm.api_version(sub, f"{ns}/{ctype}") or parent_api
        url = f"{res['id']}/{suffix}"
        try:
            if method == "list":
                data = arm.list(url, api)
            elif method == "get":
                data = arm.get(url, api)
            else:
                data = arm.post(url, api)
            if suffix.endswith(("appsettings/list", "connectionstrings/list")):
                raw_scan.append(copy.deepcopy(data))     # used only for hostname connectivity
                if include_secrets:
                    collect_settings(secrets_out, res["name"], "", suffix, data)
                mask_settings(data)       # general JSON/CSV files always stay masked
            out[suffix] = data
        except ArmError as e:
            if e.status not in (404, 405):               # 404/405 = not applicable, ignore quietly
                arm.note(url, e)
    # deployment slots have their own settings
    for slot in out.get("slots", []):
        for suffix in ("config/appsettings/list", "config/connectionstrings/list"):
            try:
                data = arm.post(f"{slot['id']}/{suffix}", parent_api)
                raw_scan.append(copy.deepcopy(data))
                if include_secrets:
                    collect_settings(secrets_out, res["name"], slot["name"], suffix, data)
            except ArmError as e:
                arm.note(f"{slot['id']}/{suffix}", e)
    if include_secrets and res["type"].lower() == "microsoft.keyvault/vaults":
        fetch_kv_secret_values(arm, res, secrets_out)
    return out


def fetch_diag_and_rbac(arm, rid, roledefs, sub):
    diag, rbac = [], []
    try:
        diag = arm.list(f"{rid}/providers/Microsoft.Insights/diagnosticSettings", "2021-05-01-preview")
    except ArmError:
        pass
    try:
        for ra in arm.list(f"{rid}/providers/Microsoft.Authorization/roleAssignments", "2022-04-01",
                           {"$filter": "atScope()"}):
            p = ra.get("properties", {})
            rdid = p.get("roleDefinitionId", "")
            if rdid and rdid not in roledefs:
                try:
                    roledefs[rdid] = arm.get(rdid, "2022-04-01")["properties"]["roleName"]
                except Exception:
                    roledefs[rdid] = rdid.split("/")[-1]
            rbac.append({"name": ra.get("name"), "principalId": p.get("principalId"),
                         "principalType": p.get("principalType"), "roleName": roledefs.get(rdid),
                         "roleDefinitionId": rdid, "scope": p.get("scope"), "condition": p.get("condition")})
    except ArmError:
        pass
    return diag, rbac


def export_template(arm, sub, rg):
    url = f"/subscriptions/{sub}/resourcegroups/{rg}/exportTemplate"
    r = arm.request("POST", url, {"api-version": "2021-04-01"},
                    {"resources": ["*"], "options": "IncludeParameterDefaultValue,IncludeComments"})
    if r.status_code == 202:
        loc = r.headers.get("Location")
        for _ in range(60):
            time.sleep(int(r.headers.get("Retry-After", 5)))
            r = arm.request("GET", loc)
            if r.status_code != 202:
                break
    if r.status_code >= 400:
        raise ArmError(r.status_code, url, r.text)
    return r.json()


# --------------------------------------------------------------------------------------
# connectivity
# --------------------------------------------------------------------------------------
def build_connectivity(bundles, rg_id, rg_rbac, raw_scans):
    known = {b["resource"]["id"].lower(): b["resource"] for b in bundles}
    known[rg_id.lower()] = {"id": rg_id, "name": rg_id.split("/")[-1], "type": "Microsoft.Resources/resourceGroups"}

    def find(m):
        m = m.lower().rstrip("/")
        best = None
        for k in known:
            if (m == k or m.startswith(k + "/")) and (best is None or len(k) > len(best)):
                best = k
        return known[best] if best else None

    def ext(m):
        parts = re.split(r"/providers/", m, flags=re.I)[1].split("/")
        return {"id": m, "name": parts[-1], "type": parts[0] + "/" + "/".join(parts[1::2]) + " (external)"}

    # hostname -> resource
    hostmap = {}
    for b in bundles:
        for _, v in flatten(b["resource"]):
            if isinstance(v, str):
                for h in HOST_RE.findall(v):
                    hostmap.setdefault(h.lower().replace(".privatelink.", "."), b["resource"])

    # principal -> owner (for RBAC edges)
    owners = {}
    for b in bundles:
        r = b["resource"]
        pid = (r.get("properties") or {}).get("principalId") if r["type"].lower().endswith("userassignedidentities") else None
        pid = pid or (r.get("identity") or {}).get("principalId")
        if pid:
            owners[pid] = r

    edges, seen = [], set()

    def add(src, tgt, rel, kind):
        if not tgt or src["id"].lower() == tgt["id"].lower():
            return
        key = (src["id"].lower(), tgt["id"].lower(), rel)
        if key in seen:
            return
        seen.add(key)
        edges.append({"source_name": src["name"], "source_type": src["type"], "relation": rel,
                      "target_name": tgt["name"], "target_type": tgt["type"], "kind": kind})

    for i, b in enumerate(bundles):
        src = b["resource"]
        for path, v in flatten({k: b[k] for k in b if k != "roleAssignments"}):
            if not isinstance(v, str):
                continue
            rel = re.sub(r"\[\d+\]", "", path)
            for m in ARM_ID_RE.findall(v):
                add(src, find(m) or ext(m), rel, "arm-reference")
            for h in HOST_RE.findall(v):
                add(src, hostmap.get(h.lower().replace(".privatelink.", ".")), rel, "hostname")
        for scan in raw_scans.get(src["id"], []):        # app-setting values (never saved to disk)
            for _, v in flatten(scan):
                if isinstance(v, str):
                    for h in HOST_RE.findall(v):
                        add(src, hostmap.get(h.lower().replace(".privatelink.", ".")), "appsettings", "hostname")
        for ra in b.get("roleAssignments", []):
            owner = owners.get(ra.get("principalId"))
            if owner:
                add(owner, src, f"RBAC: {ra.get('roleName')}", "rbac")
    for ra in rg_rbac:
        owner = owners.get(ra.get("principalId"))
        if owner:
            add(owner, known[rg_id.lower()], f"RBAC: {ra.get('roleName')}", "rbac")
    return edges


# --------------------------------------------------------------------------------------
# per-environment export
# --------------------------------------------------------------------------------------
def export_env(arm, env, sub, rg, outdir, include_secrets):
    base = outdir / env
    print(f"\n=== {env.upper()}  sub={sub}  rg={rg} ===")
    arm.errors = []
    roledefs, bundles, raw_scans, secrets_rows = {}, [], {}, []

    rg_obj = arm.get(f"/subscriptions/{sub}/resourcegroups/{rg}", "2021-04-01")
    rg_id = rg_obj["id"]
    write_json(base / "resource_group.json", rg_obj)
    try:
        write_json(base / "resource_group_locks.json",
                   arm.list(f"{rg_id}/providers/Microsoft.Authorization/locks", "2016-09-01"))
    except ArmError as e:
        arm.note("locks", e)
    _, rg_rbac = fetch_diag_and_rbac(arm, rg_id, roledefs, sub)
    write_json(base / "resource_group_rbac.json", rg_rbac)

    listing = arm.list(f"/subscriptions/{sub}/resourcegroups/{rg}/resources", "2021-04-01")
    print(f"Found {len(listing)} resources")

    for n, item in enumerate(listing, 1):
        print(f"  [{n}/{len(listing)}] {item['type']}  {item['name']}")
        api = arm.api_version(sub, item["type"])
        try:
            res = arm.get(item["id"], api)
        except ArmError as e:
            arm.note(item["id"], e)
            res = item
        res.setdefault("type", item["type"])
        res.setdefault("id", item["id"])
        scans = []
        children = fetch_children(arm, sub, res, include_secrets, scans, secrets_rows)
        raw_scans[res["id"]] = scans
        diag, rbac = fetch_diag_and_rbac(arm, res["id"], roledefs, sub)
        bundle = {"resource": res, "children": children, "diagnosticSettings": diag, "roleAssignments": rbac}
        bundles.append(bundle)
        write_json(base / "resources" / safe(res["type"]) / f"{safe(res['name'])}.json", bundle)

    write_json(base / "all_resources.json", bundles)

    if include_secrets:   # real values go ONLY into this folder; every other file stays masked
        sd = base / "secrets"
        write_json(sd / "secrets.json", secrets_rows)
        write_csv(sd / "app_settings.csv", [r for r in secrets_rows if r["source"] == "appservice"],
                  ["resource", "slot", "kind", "name", "value", "type"])
        write_csv(sd / "keyvault_secrets.csv", [r for r in secrets_rows if r["source"] == "keyvault"],
                  ["resource", "name", "value", "type", "enabled", "expires", "tags", "managed_by_certificate"])
        print(f"  Secrets exported: {len(secrets_rows)} values -> {sd}  (PROTECT THIS FOLDER)")

    # inventory.csv
    inv = []
    for b in bundles:
        r = b["resource"]
        inv.append({"name": r.get("name"), "type": r.get("type"), "kind": r.get("kind"),
                    "location": r.get("location"), "sku": r.get("sku"),
                    "identity": (r.get("identity") or {}).get("type"),
                    "provisioningState": (r.get("properties") or {}).get("provisioningState"),
                    "tags": r.get("tags"), "id": r.get("id")})
    write_csv(base / "inventory.csv", inv)

    # properties_flat.csv (long) + one wide csv per resource type
    long_rows, by_type = [], defaultdict(list)
    for b in bundles:
        r = b["resource"]
        flat = {}
        for path, v in flatten({k: b[k] for k in b}):
            long_rows.append({"resource": r["name"], "type": r["type"], "path": path, "value": v})
            flat[path] = v
        by_type[r["type"]].append({"name": r["name"], **flat})
    write_csv(base / "properties_flat.csv", long_rows, ["resource", "type", "path", "value"])
    for t, rows in by_type.items():
        write_csv(base / "csv_by_type" / f"{safe(t)}.csv", rows)

    # connectivity
    edges = build_connectivity(bundles, rg_id, rg_rbac, raw_scans)
    write_json(base / "connectivity.json", edges)
    write_csv(base / "connectivity.csv", edges,
              ["source_name", "source_type", "relation", "target_name", "target_type", "kind"])

    # official ARM template (best starting point for redeploy)
    try:
        write_json(base / "arm_template.json", export_template(arm, sub, rg))
    except Exception as e:
        arm.note("exportTemplate", e)

    # coverage check vs what you expect
    counts = defaultdict(int)
    for b in bundles:
        counts[b["resource"]["type"].lower()] += 1
    report = []
    for t, (need, envs) in EXPECTED.items():
        if env in envs:
            have = counts.get(t.lower(), 0)
            report.append({"type": t, "expected_min": need, "found": have,
                           "status": "OK" if have >= need else "MISSING"})
    write_csv(base / "coverage_check.csv", report)
    write_json(base / "errors.json", arm.errors)

    print(f"\nCoverage check ({env}):")
    for r in report:
        print(f"  {r['status']:8} {r['type']}  expected>={r['expected_min']} found={r['found']}")
    print(f"Edges in connectivity map: {len(edges)}   Non-fatal errors logged: {len(arm.errors)}")
    print(f"Output: {base.resolve()}")


def main():
    ap = argparse.ArgumentParser(description="Export Azure UAT/Prod resource groups to JSON + CSV")
    ap.add_argument("--subscription", help="Subscription id used for both envs unless overridden")
    ap.add_argument("--uat-sub")
    ap.add_argument("--prod-sub")
    ap.add_argument("--uat-rg")
    ap.add_argument("--prod-rg")
    ap.add_argument("--env", choices=["uat", "prod", "both"], default="both")
    ap.add_argument("--out", default="azure_export")
    ap.add_argument("--include-secrets", action="store_true",
                    help="Also export REAL values of App Service settings/connection strings (incl. slots) and all "
                         "Key Vault secrets into <env>/secrets/ (default: not exported, masked elsewhere)")
    a = ap.parse_args()
    a.subscription = a.subscription or DEFAULT_SUBSCRIPTION or None
    a.uat_sub = a.uat_sub or DEFAULT_UAT_SUB or None
    a.prod_sub = a.prod_sub or DEFAULT_PROD_SUB or None
    a.uat_rg = a.uat_rg or DEFAULT_UAT_RG or None
    a.prod_rg = a.prod_rg or DEFAULT_PROD_RG or None

    targets = []
    if a.env in ("uat", "both"):
        targets.append(("uat", a.uat_sub or a.subscription, a.uat_rg))
    if a.env in ("prod", "both"):
        targets.append(("prod", a.prod_sub or a.subscription, a.prod_rg))
    for env, sub, rg in targets:
        if not sub or not rg:
            sys.exit(f"Missing subscription or resource group for {env}")

    outdir = Path(a.out) / datetime.now().strftime("%Y%m%d_%H%M")
    arm = Arm()
    for env, sub, rg in targets:
        export_env(arm, env, sub, rg, outdir, a.include_secrets)
    print("\nDone. Keep this folder in a private repo / secure storage.")


if __name__ == "__main__":
    main()
