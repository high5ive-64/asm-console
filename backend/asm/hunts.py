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
     "look_for": "Any server contacting webhook.site. The advisory describes command output sent to changing webhook.site addresses.",
     "query": """DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "webhook.site"
| project Timestamp, DeviceName, RemoteUrl, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp desc"""},
    {"title": "Service principals signing in from a new network", "logs": "Microsoft Entra service principal sign-in logs",
     "attack": ["T1078.004", "T1199"], "source": "FBI",
     "look_for": "A sign-in in the last day from a network the app didn't use in the month before. To look further back, widen both time "
                 "ranges. Review failures as well as successes, and don't limit the review to published addresses. If you use or have ever "
                 "used ConnectWise, review from at least 1 October 2026, as far as your logs go back.",
     "query": """let known = AADServicePrincipalSignInLogs
    | where TimeGenerated between (ago(30d) .. ago(1d))
    | distinct AppId, AutonomousSystemNumber;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1d)
| join kind=leftanti known on AppId, AutonomousSystemNumber
| summarize Attempts = count(), Results = make_set(ResultType), Addresses = make_set(IPAddress, 20)
    by ServicePrincipalName, AppId, AutonomousSystemNumber, ResourceDisplayName"""},
    {"title": "New credentials or consent on an application", "logs": "Microsoft Entra audit logs", "attack": ["T1098.001"], "source": "FBI",
     "look_for": "Secrets, certificates, owners, consent or permissions added outside a planned change, and new applications nobody asked "
                 "for. Start with apps that have wide permissions.",
     "query": """AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName contains "Certificates and secrets management"
    or OperationName in~ ("Add service principal credentials", "Consent to application",
                          "Add delegated permission grant", "Add app role assignment to service principal",
                          "Add application", "Add service principal",
                          "Add owner to application", "Add owner to service principal")
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
| order by TimeGenerated desc"""},
    {"title": "Bursts of Azure deployment dry runs", "logs": "Azure activity log", "attack": ["T1580", "T1526"], "source": "FBI",
     "look_for": "One caller validating many deployments in minutes to learn what a stolen credential can do. Build pipelines do this too. "
                 "Check first that your activity log records validations: Microsoft's reference doesn't say whether it does.",
     "query": """AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue =~ "Microsoft.Resources/deployments/validate/action"
| summarize Attempts = dcount(CorrelationId), Addresses = make_set(CallerIpAddress, 20)
    by Caller, bin(TimeGenerated, 10m)
| where Attempts > 10"""},
    {"title": "Test files written to storage and deleted at once", "logs": "Azure Storage resource logs for blobs",
     "attack": ["T1580", "T1069.003"], "source": "FBI",
     "look_for": "A blob deleted within two seconds of being written, a quick way to test write access. Some software does this for lock "
                 "and temporary files, so look for names and callers you don't recognise.",
     "query": """StorageBlobLogs
| where TimeGenerated > ago(7d) and OperationName == "PutBlob"
| project AccountName, ObjectKey, CallerIpAddress, Written = TimeGenerated
| join kind=inner (
    StorageBlobLogs
    | where TimeGenerated > ago(7d) and OperationName == "DeleteBlob"
    | project AccountName, ObjectKey, Deleted = TimeGenerated
  ) on AccountName, ObjectKey
| where Deleted between (Written .. (Written + 2s))
| project Written, Deleted, AccountName, ObjectKey, CallerIpAddress"""},
    {"title": "Web shells in application folders", "logs": "Defender XDR, or file integrity monitoring", "attack": ["T1505.003"], "source": "FBI",
     "look_for": "Script files written by the web server or database process itself. Some deployments and plugin updates do this too, so "
                 "compare the times with your releases.",
     "query": """DeviceFileEvents
| where Timestamp > ago(30d)
| where FileName endswith ".aspx" or FileName endswith ".jsp" or FileName endswith ".php"
| where ActionType != "FileDeleted"
| where InitiatingProcessFileName in~ ("w3wp.exe", "java.exe", "php-cgi.exe", "mysqld.exe", "httpd.exe", "nginx.exe",
                                       "java", "php-fpm", "mysqld", "httpd", "apache2", "nginx")
| project Timestamp, DeviceName, FolderPath, FileName, ActionType, InitiatingProcessFileName"""},
    {"title": "Record numbers walked in order", "logs": "Web server, WAF or API gateway logs", "attack": ["T1190"], "source": "FBI",
     "look_for": "One session or address asking for hundreds of record, account or search ids in sequence, or hitting a login page at a steady "
                 "high rate. Start with partner and employee portals. Count distinct ids per session per ten minutes and compare with a normal day."},
    {"title": "AWS permission tests", "logs": "AWS CloudTrail", "attack": ["T1580", "T1087.004"], "source": "FBI",
     "look_for": "A key that suddenly makes many EC2 calls with the DryRun option. Then look for new "
                 "SSH key pairs, Elastic IP allocations and instances launched with powerful roles."},
    {"title": "Kudu and SCM activity", "logs": "Azure App Service logs", "attack": ["T1059"], "source": "FBI",
     "look_for": "Commands or file changes made through an app's scm host name from anywhere but your deployment system."},
]

HARDENING: list[dict] = [
    {"step": "Allow Kudu/SCM, hypervisor, backup and network device management only from trusted networks.", "source": "FBI"},
    {"step": "Turn off basic publishing sign-in on Azure App Service where it isn't needed.", "source": "FBI"},
    {"step": "Consider run-from-package deployments, to cut down on direct changes to a live app's files.", "source": "FBI"},
    {"step": "Require an architecture review before anything gets a public IP address.", "source": "FBI"},
    {"step": "Move portals and internal applications behind Zero Trust access where you can.", "source": "FBI"},
    {"step": "Turn on Extended Protection for Authentication on certificate authority web pages where it is supported, and require approval for higher-risk "
             "certificate requests.", "source": "FBI"},
    {"step": "Set rate, recipient and transaction limits on high-impact APIs, and alert when use is far outside normal.", "source": "FBI"},
    {"step": "Keep stack traces, SQL errors and internal paths out of responses to people who aren't signed in.", "source": "FBI"},
    {"step": "Scan repositories, container images and build pipelines for secrets continuously, and rotate what is found.", "source": "FBI"},
    {"step": "Require MFA for remote and privileged access, and alert on password spraying.", "source": "Talos"},
    {"step": "Turn on tamper protection and health monitoring for endpoint security tools.", "source": "Talos"},
    {"step": "Have fast containment steps ready: revoking tokens and credentials, disabling an app and isolating a system.", "source": "Talos"},
]
