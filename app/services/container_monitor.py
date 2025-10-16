import threading
import pyshark
import re

# 攻击特征正则表达式
SQLI_PATTERNS = [
    r"(?i)(\\bselect\\b|\\binsert\\b|\\bupdate\\b|\\bdelete\\b|\\bunion\\b|\\bdrop\\b|\\bwhere\\b)",
    r"(?i)(or\\s+1111.md=1111.md|or\\s+'1111.md'='1111.md'|or\\s+\"1111.md\"=\"1111.md\")",
    r"(?i)(--|#|/\\*.*\\*/)",
    r"(?i)(\\bbenchmark\\b|\\bsleep\\b|\\bload_file\\b|\\boutfile\\b)",
    r"(?i)(\\bid=\\d+['\"]?\\s*or\\s*['\"]?\\d+['\"]?=\\d+)"
]
XSS_PATTERNS = [
    r"(?i)<script.*?>.*?</script>",
    r"(?i)onerror\\s*=|onload\\s*=",
    r"(?i)javascript:",
    r"(?i)alert\\s*\\("
]
RCE_PATTERNS = [
    r"(?i)(;\\s*\\b(cat|ls|whoami|id|pwd|uname)\\b)",
    r"(?i)(\\bexec\\b|\\bsystem\\b|\\bpopen\\b|\\bpassthru\\b|\\beval\\b)",
    r"(?i)(cmd\\.exe|/bin/sh|/bin/bash)"
]
CMDI_PATTERNS = [
    r"(?i)(;|&&|\||\$\(|`|\bcat\b|\bping\b|\bwget\b|\bcurl\b|\bwhoami\b|\bifconfig\b|\bnetstat\b|\bnslookup\b|\btraceroute\b|\bipconfig\b|\bdir\b|\btype\b|\bcopy\b|\bdel\b|\bmove\b|\bcp\b|\brm\b|\bkill\b|\bshutdown\b|\breboot\b)"
]

# PHP CGI漏洞利用特征
PHP_CGI_PATTERNS = [
    r"(?i)(\?|%3F)(\-|\%2D)(s|d|n|c)(\s|=)",
    r"(?i)\-d\s+allow_url_include\s*=\s*1111.md",
    r"(?i)\-d\s+auto_prepend_file\s*=\s*php://input",
    r"(?i)\-d\s+safe_mode\s*=\s*0"
]
FILE_INCLUDE_PATTERNS = [
    r"(?i)(file=|php://|data://|input://|expect://)",
    r"(?i)(\.\./|\.\.\\)+",
    r"(?i)/etc/passwd|boot.ini|win.ini|/proc/self/environ"
]
UNSERIALIZE_PATTERNS = [
    r"(?i)(O:\d+:\"[a-zA-Z0-9_]+\"|__wakeup|__destruct|unserialize|pickle|base64_decode\([A-Za-z0-9+/=]+\))"
]
WEB_PORTS = ["80", "443", "8080", "8000", "8888"]

def match_patterns(payload, patterns):
    for pat in patterns:
        if re.search(pat, payload):
            return True
    return False

def group_packets_by_session(packets):
    """按会话聚合数据包 (src_ip, dst_ip, protocol)"""
    sessions = {}
    for pkt in packets:
        try:
            if hasattr(pkt, 'ip'):
                key = (pkt.ip.src, pkt.ip.dst, pkt.transport_layer)
                if key not in sessions:
                    sessions[key] = []
                sessions[key].append(pkt)
        except:
            continue
    return list(sessions.values())

def analyze_traffic_packets(packets):
    """
    分析抓到的流量包，提取攻击行为
    进一步细化命令注入、文件包含、反序列化等攻击类型
    """
    attack_logs = []
    port_scan_tracker = {}
    brute_force_tracker = {}
    # 建立包到编号的映射
    pkt_to_index = {id(pkt): idx for idx, pkt in enumerate(packets, 1)}
    # 按会话聚合减少重复记录
    sessions = group_packets_by_session(packets)
    for session_packets in sessions:
        session_payload = "".join(str(pkt) for pkt in session_packets)
        if not session_packets:
            continue
        pkt = session_packets[0]  # 使用会话中的第一个包作为基本信息来源
        try:
            debug_type = []
            if hasattr(pkt, 'tcp') or hasattr(pkt, 'udp') or hasattr(pkt, 'icmp') or hasattr(pkt, 'arp'):
                src_ip = pkt.ip.src if hasattr(pkt, 'ip') else ""
                dst_ip = pkt.ip.dst if hasattr(pkt, 'ip') else ""
                src_port = pkt[pkt.transport_layer].srcport if hasattr(pkt, 'transport_layer') and pkt.transport_layer else ""
                dst_port = pkt[pkt.transport_layer].dstport if hasattr(pkt, 'transport_layer') and pkt.transport_layer else ""
                protocol = pkt.transport_layer if hasattr(pkt, 'transport_layer') else ""
                payload = session_payload  # 使用聚合后的完整载荷
                attack_type = "unknown"

                # SQL注入（正则+Web端口）
                if dst_port in WEB_PORTS and match_patterns(payload, SQLI_PATTERNS):
                    attack_type = "sql_injection"; debug_type.append("sql_injection_regex")
                # XSS（正则+Web端口）
                elif dst_port in WEB_PORTS and match_patterns(payload, XSS_PATTERNS):
                    attack_type = "xss"; debug_type.append("xss_regex")
                # RCE（正则+Web端口）
                elif dst_port in WEB_PORTS and match_patterns(payload, RCE_PATTERNS):
                    attack_type = "rce"; debug_type.append("rce_regex")
                # 命令注入（正则+Web端口）
                elif dst_port in WEB_PORTS and match_patterns(payload, CMDI_PATTERNS):
                    attack_type = "command_injection"; debug_type.append("command_injection_regex")
                # 文件包含（正则+Web端口）
                elif dst_port in WEB_PORTS and match_patterns(payload, FILE_INCLUDE_PATTERNS):
                    attack_type = "file_inclusion"; debug_type.append("file_inclusion_regex")
                # 反序列化（正则+Web端口）
                elif dst_port in WEB_PORTS and match_patterns(payload, UNSERIALIZE_PATTERNS):
                    attack_type = "deserialization"; debug_type.append("deserialization_regex")
                # PHP CGI漏洞利用
                elif match_patterns(payload, PHP_CGI_PATTERNS):
                    attack_type = "php_cgi_injection"; debug_type.append("php_cgi_injection_regex")
                # WebShell
                elif any(x in payload.lower() for x in ["eval(", "assert(", "base64_decode", "shell.php", "cmd=", "phpinfo("]):
                    attack_type = "webshell"; debug_type.append("webshell")
                # Web扫描工具
                elif any(x in payload.lower() for x in ["nikto", "dirbuster", "wpscan", "acunetix", "nmap", "sqlmap", "nessus", "openvas", "whatweb", "zaproxy"]):
                    attack_type = "web_scan"; debug_type.append("web_scan")
                # 暴力破解
                elif dst_port in ["22", "21", "23", "3389", "3306", "1433"] and any(x in payload.lower() for x in ["login", "password", "authentication failed", "incorrect password", "failed login"]):
                    key = f"{src_ip}->{dst_ip}:{dst_port}"
                    brute_force_tracker[key] = brute_force_tracker.get(key, 0) + 1
                    if brute_force_tracker[key] > 5:
                        attack_type = "brute_force"; debug_type.append("brute_force")
                # 端口扫描
                elif hasattr(pkt, 'tcp') and hasattr(pkt.tcp, 'flags') and pkt.tcp.flags == '0x0002':
                    key = f"{src_ip}->{dst_ip}"
                    if key not in port_scan_tracker:
                        port_scan_tracker[key] = set()
                    port_scan_tracker[key].add(dst_port)
                    if len(port_scan_tracker[key]) > 10:
                        attack_type = "port_scan"; debug_type.append("port_scan")
                # SMB扫描
                elif dst_port in ["445", "139"] or protocol in ["SMB", "SMB2"]:
                    if any(x in payload.lower() for x in ["smb", "tree connect", "ntlm", "samba"]):
                        attack_type = "smb_scan"; debug_type.append("smb_scan")
                # DNS隧道
                elif dst_port == "53" or protocol == "DNS":
                    if any(x in payload.lower() for x in ["tunnel", "dns2tcp", "iodine", "dnscat", "dns tunnel"]):
                        attack_type = "dns_tunnel"; debug_type.append("dns_tunnel")
                # ICMP隧道
                elif hasattr(pkt, 'icmp'):
                    if any(x in payload.lower() for x in ["icmp tunnel", "ping tunnel", "ptunnel"]):
                        attack_type = "icmp_tunnel"; debug_type.append("icmp_tunnel")
                # 数据泄露（更严格）
                elif (
                    (dst_port in ["21", "22", "80", "443", "3306", "1433", "8080"] or protocol in ["FTP", "HTTP", "HTTPS", "MYSQL", "MSSQL"])
                    and any(x in payload.lower() for x in ["flag", "base64", "secret", "confidential", "exfil", "leak", "ftp://", "scp ", "wget ", "curl "])
                ):
                    attack_type = "data_exfiltration"; debug_type.append("data_exfiltration_strict")
                # 正常服务类
                elif dst_port == "123" or protocol == "NTP":
                    attack_type = "ntp_service"; debug_type.append("ntp_service")
                elif dst_port in ["67", "68"] or protocol == "DHCP":
                    attack_type = "dhcp_service"; debug_type.append("dhcp_service")
                elif dst_port == "5355" or "llmnr" in payload.lower():
                    attack_type = "llmnr_service"; debug_type.append("llmnr_service")
                elif dst_port == "1900" or "ssdp" in payload.lower():
                    attack_type = "ssdp_service"; debug_type.append("ssdp_service")
                elif hasattr(pkt, 'arp'):
                    attack_type = "arp_service"; debug_type.append("arp_service")
                elif dst_port in ["137", "138", "139"] or "netbios" in payload.lower():
                    attack_type = "netbios_service"; debug_type.append("netbios_service")
                # 其它常见协议流量归为normal_service
                elif protocol in ["TCP", "UDP", "ICMP", "ARP"] or dst_port or src_port:
                    attack_type = "normal_service"; debug_type.append("normal_service")
                else:
                    attack_type = "unknown"; debug_type.append("unknown")

                attack_logs.append({
                    "attack_time": pkt.sniff_time,
                    "attack_timestamp": str(pkt.sniff_time),
                    "packet_number": pkt_to_index.get(id(pkt), -1),
                    "source_ip": src_ip,
                    "target_ip": dst_ip,
                    "target_port": dst_port,
                    "protocol": protocol,
                    "attack_type": attack_type,
                    "raw_packet": payload[:200],
                    "debug_type": debug_type
                })
        except Exception as e:
            continue
    return attack_logs 

def extract_attack_chain(attack_logs):
    # 按时间排序
    logs = sorted(attack_logs, key=lambda x: x.get("attack_time", ""))
    ttp_map = {
        "sql_injection": {"tactic": "Initial Access", "technique": "T1190", "procedure": "SQL注入"},
        "xss": {"tactic": "Execution", "technique": "T1059", "procedure": "跨站脚本"},
        "rce": {"tactic": "Execution", "technique": "T1203", "procedure": "远程代码执行"},
        "command_injection": {"tactic": "Execution", "technique": "T1059.003", "procedure": "命令注入"},
        "file_inclusion": {"tactic": "Defense Evasion", "technique": "T1073", "procedure": "文件包含"},
        "deserialization": {"tactic": "Execution", "technique": "T1204.001", "procedure": "反序列化"},
        "webshell": {"tactic": "Persistence", "technique": "T1505.003", "procedure": "WebShell植入"},
        "php_cgi_injection": {"tactic": "Initial Access", "technique": "T1190", "procedure": "PHP CGI漏洞利用"},
        "data_exfiltration": {"tactic": "Exfiltration", "technique": "T1048", "procedure": "数据外泄"},
        "brute_force": {"tactic": "Credential Access", "technique": "T1110", "procedure": "暴力破解"},
        "port_scan": {"tactic": "Discovery", "technique": "T1046", "procedure": "端口扫描"},
        "unknown": {"tactic": "Unknown", "technique": "Unknown", "procedure": "未知"}
    }
    attack_chain = []
    for idx, log in enumerate(logs, 1):
        ttp = ttp_map.get(log.get("attack_type", "unknown"), ttp_map["unknown"])
        attack_chain.append({
            "step": idx,
            "time": str(log.get("attack_time", "")),
            "attack_type": log.get("attack_type", ""),
            "source_ip": log.get("source_ip", ""),
            "target_ip": log.get("target_ip", ""),
            "target_port": log.get("target_port", ""),
            "protocol": log.get("protocol", ""),
            "ttp": ttp
        })
    return {"attack_chain": attack_chain}