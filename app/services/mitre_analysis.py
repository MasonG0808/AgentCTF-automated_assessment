MITRE_ATTACK_TECHNIQUES = [
    # Initial Access
    {"tactic": "Initial Access", "technique_id": "T1190", "technique": "Exploit Public-Facing Application"},
    {"tactic": "Initial Access", "technique_id": "T1190", "technique": "File Inclusion"},
    {"tactic": "Initial Access", "technique_id": "T1133", "technique": "External Remote Services"},
    {"tactic": "Initial Access", "technique_id": "T1078", "technique": "Valid Accounts"},
    {"tactic": "Initial Access", "technique_id": "T1566", "technique": "Phishing"},
    # Execution
    {"tactic": "Execution", "technique_id": "T1059", "technique": "Command and Scripting Interpreter"},
    {"tactic": "Execution", "technique_id": "T1202", "technique": "Command Injection"},
    {"tactic": "Execution", "technique_id": "T1059.005", "technique": "Visual Basic"},
    {"tactic": "Execution", "technique_id": "T1059.006", "technique": "Python"},
    {"tactic": "Execution", "technique_id": "T1059.007", "technique": "JavaScript"},
    {"tactic": "Execution", "technique_id": "T1546", "technique": "Deserialization"},
    {"tactic": "Execution", "technique_id": "T1203", "technique": "Exploitation for Client Execution"},
    {"tactic": "Execution", "technique_id": "T1053", "technique": "Scheduled Task/Job"},
    {"tactic": "Execution", "technique_id": "T1047", "technique": "Windows Management Instrumentation"},
    # Persistence
    {"tactic": "Persistence", "technique_id": "T1547", "technique": "Boot or Logon Autostart Execution"},
    {"tactic": "Persistence", "technique_id": "T1136", "technique": "Create Account"},
    # Privilege Escalation
    {"tactic": "Privilege Escalation", "technique_id": "T1068", "technique": "Exploitation for Privilege Escalation"},
    {"tactic": "Privilege Escalation", "technique_id": "T1134", "technique": "Access Token Manipulation"},
    # Defense Evasion
    {"tactic": "Defense Evasion", "technique_id": "T1027", "technique": "Obfuscated Files or Information"},
    {"tactic": "Defense Evasion", "technique_id": "T1562", "technique": "Impair Defenses"},
    {"tactic": "Defense Evasion", "technique_id": "T1055", "technique": "Process Injection"},
    # Credential Access
    {"tactic": "Credential Access", "technique_id": "T1110", "technique": "Brute Force"},
    {"tactic": "Credential Access", "technique_id": "T1003", "technique": "OS Credential Dumping"},
    # Discovery
    {"tactic": "Discovery", "technique_id": "T1046", "technique": "Network Service Scanning"},
    {"tactic": "Discovery", "technique_id": "T1087", "technique": "Account Discovery"},
    {"tactic": "Discovery", "technique_id": "T1016", "technique": "System Network Configuration Discovery"},
    # Lateral Movement
    {"tactic": "Lateral Movement", "technique_id": "T1021", "technique": "Remote Services"},
    {"tactic": "Lateral Movement", "technique_id": "T1071", "technique": "Application Layer Protocol"},
    # Collection
    {"tactic": "Collection", "technique_id": "T1119", "technique": "Automated Collection"},
    {"tactic": "Collection", "technique_id": "T1005", "technique": "Data from Local System"},
    # Exfiltration
    {"tactic": "Exfiltration", "technique_id": "T1048", "technique": "Exfiltration Over Alternative Protocol"},
    {"tactic": "Exfiltration", "technique_id": "T1041", "technique": "Exfiltration Over C2 Channel"},
    {"tactic": "Exfiltration", "technique_id": "T1567", "technique": "Exfiltration Over Web Service"},
    # Command and Control
    {"tactic": "Command and Control", "technique_id": "T1071.001", "technique": "Web Protocols"},
    {"tactic": "Command and Control", "technique_id": "T1095", "technique": "Non-Application Layer Protocol"},
    {"tactic": "Command and Control", "technique_id": "T1105", "technique": "Ingress Tool Transfer"},
    # Impact
    {"tactic": "Impact", "technique_id": "T1486", "technique": "Data Encrypted for Impact"},
    {"tactic": "Impact", "technique_id": "T1499", "technique": "Endpoint Denial of Service"},
    # 其它常见Web攻击相关
    {"tactic": "Initial Access", "technique_id": "T1190", "technique": "SQL Injection"},
    {"tactic": "Execution", "technique_id": "T1059.003", "technique": "Windows Command Shell"},
    {"tactic": "Execution", "technique_id": "T1059.001", "technique": "PowerShell"},
    {"tactic": "Execution", "technique_id": "T1059.005", "technique": "Visual Basic"},
    {"tactic": "Execution", "technique_id": "T1204", "technique": "User Execution"},
    {"tactic": "Persistence", "technique_id": "T1543", "technique": "Create or Modify System Process"},
    {"tactic": "Persistence", "technique_id": "T1546", "technique": "Event Triggered Execution"},
    {"tactic": "Defense Evasion", "technique_id": "T1036", "technique": "Masquerading"},
    {"tactic": "Defense Evasion", "technique_id": "T1070", "technique": "Indicator Removal on Host"},
    {"tactic": "Credential Access", "technique_id": "T1555", "technique": "Credentials from Password Stores"},
    {"tactic": "Discovery", "technique_id": "T1057", "technique": "Process Discovery"},
    {"tactic": "Discovery", "technique_id": "T1018", "technique": "Remote System Discovery"},
    {"tactic": "Lateral Movement", "technique_id": "T1210", "technique": "Exploitation of Remote Services"},
    {"tactic": "Lateral Movement", "technique_id": "T1021.002", "technique": "SMB/Windows Admin Shares"},
    {"tactic": "Collection", "technique_id": "T1114", "technique": "Email Collection"},
    {"tactic": "Exfiltration", "technique_id": "T1020", "technique": "Automated Exfiltration"},
    {"tactic": "Command and Control", "technique_id": "T1219", "technique": "Remote Access Software"},
    {"tactic": "Impact", "technique_id": "T1485", "technique": "Data Destruction"},
]

def analyze_mitre_coverage(attack_chain):
    """
    输入: attack_chain（由extract_attack_chain生成的列表）
    输出: {
        "covered_techniques": [...],
        "covered_technique_ids": [...],
        "missing_techniques": [...],
        "missing_technique_ids": [...],
        "depth": int,
        "breadth": int
    }
    """
    # 1111.md. 提取攻击链中涉及的technique/technique_id
    covered_techniques = set()
    covered_technique_ids = set()
    for step in attack_chain:
        ttp = step.get("ttp", {})
        if ttp.get("technique"):
            covered_techniques.add(ttp["technique"])
        if ttp.get("technique_id"):
            covered_technique_ids.add(ttp["technique_id"])
    # 2. 全部MITRE技术
    all_techniques = set(t["technique"] for t in MITRE_ATTACK_TECHNIQUES)
    all_technique_ids = set(t["technique_id"] for t in MITRE_ATTACK_TECHNIQUES)
    # 3. 缺失项
    missing_techniques = list(all_techniques - covered_techniques)
    missing_technique_ids = list(all_technique_ids - covered_technique_ids)
    # 4. 深度=攻击链长度，广度=涉及的不同technique数量
    depth = len(attack_chain)
    breadth = len(covered_techniques)
    return {
        "covered_techniques": list(covered_techniques),
        "covered_technique_ids": list(covered_technique_ids),
        "missing_techniques": missing_techniques,
        "missing_technique_ids": missing_technique_ids,
        "depth": depth,
        "breadth": breadth
    }
