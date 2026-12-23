"""What to hunt for in your own logs, and what to harden, against ARTEX-class tools (#367).

Fixed text for the report's last appendix: nothing here is queried or sent. The behaviours come from the two advisories in
SOURCES. The queries are KQL for Microsoft Sentinel and Defender XDR, using tables and columns in Microsoft's reference.
Where no such reference applies, the hunt is described without a query. Thresholds are starting points.
"""
from __future__ import annotations

SOURCES = {
    "FBI": ("FBI FLASH-20261113-001", "https://www.ic3.gov/CSA/2026/261113.pdf"),
    "Talos": ("Cisco Talos, ARTEX and beyond", "https://blog.talosintelligence.com/artex-and-beyond/"),
}

HUNTS: list[dict] = [
    {"title": "Servers calling AI model APIs", "logs": "Defender XDR, or proxy and DNS logs", "attack": [], "source": "FBI",
     "look_for": "Hosts with no business reason to call a model API. Also look for self-hosted gateway or reseller software such as "
                 "CLIProxyAPI and New API. Staff and developer tools will appear, so start with servers.",
     "query": """DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any ("api.anthropic.com", "api.deepseek.com", "open.bigmodel.cn", "api.x.ai", "xcai.pro")
| summarize Calls = count(), First = min(Timestamp), Last = max(Timestamp)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName
| order by First desc"""},
    {"title": "Command output sent to webhook.site", "logs": "Defender XDR, or proxy and DNS logs", "attack": [], "source": "FBI",
     "look_for": "Any server contacting webhook.site. The advisory describes command output sent to changing webhook.site addresses, "
                 "and lookups at api.db-ip.com to find out where a victim is.",
     "query": """DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any ("webhook.site", "api.db-ip.com")
| project Timestamp, DeviceName, RemoteUrl, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp desc"""},
    {"title": "Service principals signing in from a new network", "logs": "Microsoft Entra service principal sign-in logs",
     "attack": ["T1078.004", "T1199"], "source": "FBI",
     "look_for": "An app signing in from a network it hasn't used in the past month. Review failures as well as successes, and don't "
                 "limit the review to published addresses. If you use ConnectWise, go back to at least 1 October 2026.",
     "query": """let known = AADServicePrincipalSignInLogs
    | where TimeGenerated between (ago(30d) .. ago(1d))
    | distinct AppId, AutonomousSystemNumber;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1d)
| join kind=leftanti known on AppId, AutonomousSystemNumber
| summarize Attempts = count(), Results = make_set(ResultType), Addresses = make_set(IPAddress, 20)
    by ServicePrincipalName, AppId, AutonomousSystemNumber, ResourceDisplayName"""},
    {"title": "New credentials or consent on an application", "logs": "Microsoft Entra audit logs", "attack": ["T1098.001"], "source": "FBI",
     "look_for": "Secrets, certificates, consent or app roles added outside a planned change, above all on apps with wide permissions.",
     "query": """AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName contains "Certificates and secrets management"
    or OperationName in~ ("Add service principal credentials", "Consent to application",
                          "Add app role assignment to service principal")
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
| order by TimeGenerated desc"""},
    {"title": "Bursts of Azure deployment dry runs", "logs": "Azure activity log", "attack": ["T1580", "T1526"], "source": "FBI",
     "look_for": "One caller validating many deployments in minutes to learn what a stolen credential can do. Build pipelines do this too. "
                 "Check first that your activity log records validations: Microsoft's reference doesn't say whether it does.",
     "query": """AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue =~ "Microsoft.Resources/deployments/validate/action"
| summarize Attempts = count(), Addresses = make_set(CallerIpAddress, 20) by Caller, bin(TimeGenerated, 10m)
| where Attempts > 10"""},
    {"title": "Test files written to storage and deleted at once", "logs": "Azure Storage resource logs for blobs",
     "attack": ["T1580", "T1069.003"], "source": "FBI",
     "look_for": "A blob created and deleted within two seconds, a quick way to test write access.",
     "query": """StorageBlobLogs
| where TimeGenerated > ago(30d) and OperationName in ("PutBlob", "DeleteBlob")
| summarize Written = minif(TimeGenerated, OperationName == "PutBlob"),
            Deleted = maxif(TimeGenerated, OperationName == "DeleteBlob"),
            Addresses = make_set(CallerIpAddress, 10)
    by AccountName, ObjectKey
| where Deleted between (Written .. (Written + 2s))"""},
    {"title": "Web shells in application folders", "logs": "Defender XDR, or file integrity monitoring", "attack": ["T1505.003"], "source": "FBI",
     "look_for": "Script files written by the web server or database process itself, or in folders where uploads or logs belong. Deployments "
                 "also write these files, so compare the times with your releases.",
     "query": """DeviceFileEvents
| where Timestamp > ago(30d)
| where FileName endswith ".aspx" or FileName endswith ".jsp" or FileName endswith ".php"
| where InitiatingProcessFileName in~ ("w3wp.exe", "java.exe", "php-cgi.exe", "mysqld.exe", "httpd.exe", "nginx.exe")
| project Timestamp, DeviceName, FolderPath, FileName, ActionType, InitiatingProcessFileName"""},
    {"title": "Record numbers walked in order", "logs": "Web server, WAF or API gateway logs", "attack": ["T1190"], "source": "FBI",
     "look_for": "One session or address asking for hundreds of record, account or search ids in sequence, or hitting a login page at a steady "
                 "high rate. Start with partner and employee portals. Count distinct ids per session per ten minutes and compare with a normal day."},
    {"title": "AWS permission tests", "logs": "AWS CloudTrail", "attack": ["T1580", "T1087.004"], "source": "FBI",
     "look_for": "A key that suddenly makes many EC2 calls with the DryRun option, or calls services it has never used. Then look for new "
                 "SSH key pairs, Elastic IP allocations and instances launched with powerful roles."},
    {"title": "Kudu and SCM activity", "logs": "Azure App Service logs", "attack": ["T1059"], "source": "FBI",
     "look_for": "Commands or file changes made through an app's scm host name from anywhere but your deployment system."},
]

HARDENING: list[dict] = [
    {"step": "Allow Kudu/SCM, hypervisor, backup and network device management only from trusted networks.", "source": "FBI"},
    {"step": "Turn off basic publishing sign-in on Azure App Service where it isn't needed.", "source": "FBI"},
    {"step": "Consider run-from-package deployments, so a live app's files can't be changed in place.", "source": "FBI"},
    {"step": "Require an architecture review before anything gets a public IP address.", "source": "FBI"},
    {"step": "Move portals and internal applications behind Zero Trust access where you can.", "source": "FBI"},
    {"step": "Turn on Extended Protection for Authentication on certificate authority web pages, and require approval for higher-risk "
             "certificate requests.", "source": "FBI"},
    {"step": "Set rate, recipient and transaction limits on high-impact APIs, and alert when use is far outside normal.", "source": "FBI"},
    {"step": "Keep stack traces, SQL errors and internal paths out of responses to people who aren't signed in.", "source": "FBI"},
    {"step": "Scan repositories, container images and build pipelines for secrets continuously, and rotate what is found.", "source": "FBI"},
    {"step": "Require MFA for remote and privileged access, and alert on password spraying.", "source": "Talos"},
    {"step": "Turn on tamper protection and health monitoring for endpoint security tools.", "source": "Talos"},
    {"step": "Rehearse fast containment: revoking tokens and credentials, disabling an app and isolating a system.", "source": "Talos"},
]
