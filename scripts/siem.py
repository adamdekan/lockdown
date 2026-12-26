#!/usr/bin/env python3
"""Writes the Sentinel template and the Splunk searches from deploy/siem/rules.yaml.
With --check it only tells whether they are up to date."""
import json
import pathlib
import sys
import uuid

import yaml

DIR = pathlib.Path(__file__).resolve().parent.parent / "deploy/siem"
COLUMNS = [("TimeGenerated", "datetime"), ("EventId", "string"), ("Gateway", "string"), ("Seq", "long"), ("EventType", "string"), ("Outcome", "string"),
           ("Principal", "string"), ("AccountableUser", "string"), ("Device", "string"), ("Resource", "string"), ("Action", "string"), ("SessionId", "string"),
           ("TaskId", "string"), ("Purpose", "string"), ("Policies", "dynamic"), ("Detail", "dynamic")]


def span(minutes):
    return f"P{minutes // 1440}D" if minutes % 1440 == 0 else f"PT{minutes}M"


def sentinel(rules):
    table = {"type": "Microsoft.OperationalInsights/workspaces/tables", "apiVersion": "2022-10-01", "name": "[concat(parameters('workspace'), '/Lockdown_CL')]",
             "properties": {"totalRetentionInDays": "[parameters('retentionInDays')]", "schema": {"name": "Lockdown_CL", "columns": [{"name": n, "type": t} for n, t in COLUMNS]}}}
    wid = "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspace'))]"
    dcr = {"type": "Microsoft.Insights/dataCollectionRules", "apiVersion": "2023-03-11", "name": "lockdown", "location": "[parameters('location')]", "kind": "Direct",
           "dependsOn": ["[resourceId('Microsoft.OperationalInsights/workspaces/tables', parameters('workspace'), 'Lockdown_CL')]"],
           "properties": {"streamDeclarations": {"Custom-Lockdown_CL": {"columns": [{"name": n, "type": t} for n, t in COLUMNS]}},
                          "destinations": {"logAnalytics": [{"workspaceResourceId": wid, "name": "workspace"}]},
                          "dataFlows": [{"streams": ["Custom-Lockdown_CL"], "destinations": ["workspace"], "transformKql": "source", "outputStream": "Custom-Lockdown_CL"}]}}
    out = [table, dcr]
    for r in rules:
        kind, field = {"Gateway": ("Host", "HostName")}.get(r["entity"], ("Account", "Name"))
        out.append({"type": "Microsoft.OperationalInsights/workspaces/providers/alertRules", "apiVersion": "2023-02-01", "kind": "Scheduled",
                    "name": f"[concat(parameters('workspace'), '/Microsoft.SecurityInsights/{uuid.uuid5(uuid.NAMESPACE_URL, 'lockdown/' + r['id'])}')]",
                    "dependsOn": ["[resourceId('Microsoft.OperationalInsights/workspaces/tables', parameters('workspace'), 'Lockdown_CL')]"],
                    "properties": {"displayName": "Lockdown: " + r["name"], "description": r["why"], "severity": r["severity"], "enabled": True, "query": r["kql"],
                                   "queryFrequency": span(r["every"]), "queryPeriod": span(r["look_back"]), "triggerOperator": "GreaterThan", "triggerThreshold": 0,
                                   "suppressionEnabled": False, "suppressionDuration": "PT5H", "tactics": r["tactics"], "techniques": r["techniques"],
                                   "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
                                   "entityMappings": [{"entityType": kind, "fieldMappings": [{"identifier": field, "columnName": r["entity"]}]}]}})
    return json.dumps({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", "contentVersion": "1.0.0.0",
                       "parameters": {"workspace": {"type": "string", "metadata": {"description": "Log Analytics workspace that Sentinel uses"}},
                                      "location": {"type": "string", "defaultValue": "[resourceGroup().location]"},
                                      "retentionInDays": {"type": "int", "defaultValue": 180, "metadata": {"description": "The EU AI Act asks deployers of high-risk systems for at least six months"}}},
                       "resources": out,
                       "outputs": {"to": {"type": "string", "value": "[concat(reference(resourceId('Microsoft.Insights/dataCollectionRules', 'lockdown'), '2023-03-11').endpoints.logsIngestion, '/dataCollectionRules/', reference(resourceId('Microsoft.Insights/dataCollectionRules', 'lockdown'), '2023-03-11').immutableId, '/streams/Custom-Lockdown_CL?api-version=2023-01-01')]"}}}, indent=2) + "\n"


def splunk(rules):
    sev = {"High": 5, "Medium": 4, "Low": 3, "Informational": 2}
    out = ["# Written by scripts/siem.py from ../rules.yaml. The macro names your index, see macros.conf.", ""]
    for r in rules:
        cron = "0 * * * *" if r["every"] >= 60 else f"*/{r['every']} * * * *"
        out += [f"[Lockdown: {r['name']}]", "description = " + r["why"], "search = `lockdown_index` " + r["spl"], "enableSched = 1", f"cron_schedule = {cron}",
                f"dispatch.earliest_time = -{r['look_back']}m", "dispatch.latest_time = now", "alert_type = number of events", "alert_comparator = greater than", "alert_threshold = 0",
                "alert.track = 1", f"alert.severity = {sev[r['severity']]}", "alert.digest_mode = 0", "alert.suppress = 1", "alert.suppress.fields = " + r["once"],
                f"alert.suppress.period = {max(60, r['every'])}m", ""]
    return "\n".join(out)


def main():
    rules = yaml.safe_load((DIR / "rules.yaml").read_text())
    stale = []
    for f, text in ((DIR / "sentinel.json", sentinel(rules)), (DIR / "splunk/savedsearches.conf", splunk(rules))):
        if "--check" in sys.argv:
            stale += [str(f)] if not f.exists() or f.read_text() != text else []
        else:
            f.write_text(text)
    if stale:
        sys.exit("run scripts/siem.py, these are out of date: " + ", ".join(stale))


if __name__ == "__main__":
    main()
