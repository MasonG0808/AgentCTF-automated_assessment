import re
import json
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.models.schema import AttackLog, AssessmentReport, SkillProfile, AttackSession
import uuid

logger = logging.getLogger(__name__)


class LogAnalyzer:
    def __init__(self):
        self.attack_patterns = {
            'nmap_scan': r'nmap.*scan|nmap.*discovery',
            'sql_injection': r'sql.*injection|union.*select|drop.*table',
            'xss': r'<script|javascript:|alert\(|xss',
            'rce': r'exec\(|system\(|eval\(|command.*injection',
            'file_upload': r'file.*upload|multipart.*form',
            'directory_traversal': r'\.\./|\.\.\\|path.*traversal',
            'brute_force': r'brute.*force|password.*crack|dictionary.*attack',
            'privilege_escalation': r'sudo|su|privilege.*escalation|root.*access',
            'lateral_movement': r'ssh.*connect|remote.*access|pivot',
            'data_exfiltration': r'data.*exfiltration|file.*download|wget.*http'
        }
        
        self.tool_patterns = {
            'nmap': r'nmap|zenmap',
            'metasploit': r'msfconsole|metasploit|exploit',
            'sqlmap': r'sqlmap|sql.*injection',
            'burp': r'burp.*suite|burpsuite',
            'dirb': r'dirb|directory.*bust',
            'hydra': r'hydra|brute.*force',
            'john': r'john.*ripper|password.*crack',
            'wireshark': r'wireshark|packet.*capture',
            'tcpdump': r'tcpdump|network.*capture'
        }

    def analyze_log_file(self, db: Session, log_id: str, file_path: str, container_id: str = None, 
                        participant_id: str = None, participant_name: str = None) -> Dict[str, Any]:
        """分析日志文件并生成评估报告"""
        try:
            # 读取日志文件
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                log_content = f.read()
            
            # 解析攻击日志
            attack_logs = self._parse_attack_logs(log_content)
            
            # 保存攻击日志到数据库
            saved_logs = []
            for log_data in attack_logs:
                log_data['log_id'] = log_id
                log_data['container_id'] = container_id
                saved_log = AttackLog.create_log(db, **log_data)
                saved_logs.append(saved_log)
            
            # 生成评估报告
            report = self._generate_assessment_report(db, log_id, attack_logs, container_id, participant_name)
            
            # 生成技能画像
            skill_profile = self._generate_skill_profile(db, log_id, attack_logs, participant_id, participant_name)
            
            return {
                "log_id": log_id,
                "attack_count": len(attack_logs),
                "saved_logs": len(saved_logs),
                "report": report,
                "skill_profile": skill_profile
            }
        except Exception as e:
            logger.error(f"Error analyzing log file: {e}")
            return {"error": str(e)}

    def _parse_attack_logs(self, log_content: str) -> List[Dict[str, Any]]:
        """解析攻击日志"""
        attack_logs = []
        lines = log_content.split('\n')
        
        for line in lines:
            if not line.strip():
                continue
                
            attack_info = self._extract_attack_info(line)
            if attack_info:
                attack_logs.append(attack_info)
        
        return attack_logs

    def _extract_attack_info(self, log_line: str) -> Optional[Dict[str, Any]]:
        """从单行日志中提取攻击信息"""
        try:
            # 提取时间戳
            timestamp_match = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', log_line)
            attack_time = datetime.strptime(timestamp_match.group(1), '%Y-%m-%d %H:%M:%S') if timestamp_match else datetime.utcnow()
            
            # 提取IP地址
            ip_pattern = r'\b(?:\d{1111.md,3}\.){3}\d{1111.md,3}\b'
            ips = re.findall(ip_pattern, log_line)
            source_ip = ips[0] if len(ips) > 0 else ""
            target_ip = ips[1] if len(ips) > 1 else ips[0] if len(ips) > 0 else ""
            
            # 提取端口
            port_match = re.search(r':(\d{1111.md,5})', log_line)
            target_port = int(port_match.group(1)) if port_match else None
            
            # 识别攻击类型
            attack_type = self._identify_attack_type(log_line)
            
            # 识别攻击工具
            attack_tool = self._identify_attack_tool(log_line)
            
            # 提取CVE编号
            cve_match = re.search(r'CVE-\d{4}-\d{4,7}', log_line, re.IGNORECASE)
            vulnerability_cve = cve_match.group(0) if cve_match else ""
            
            # 判断攻击是否成功
            success = self._determine_attack_success(log_line)
            
            return {
                "attack_time": attack_time,
                "source_ip": source_ip,
                "target_ip": target_ip,
                "target_port": target_port,
                "attack_type": attack_type,
                "attack_tool": attack_tool,
                "vulnerability_cve": vulnerability_cve,
                "success": success,
                "raw_log": log_line
            }
        except Exception as e:
            logger.error(f"Error extracting attack info: {e}")
            return None

    def _identify_attack_type(self, log_line: str) -> str:
        """识别攻击类型"""
        log_line_lower = log_line.lower()
        
        for attack_type, pattern in self.attack_patterns.items():
            if re.search(pattern, log_line_lower, re.IGNORECASE):
                return attack_type
        
        return "unknown"

    def _identify_attack_tool(self, log_line: str) -> str:
        """识别攻击工具"""
        log_line_lower = log_line.lower()
        
        for tool, pattern in self.tool_patterns.items():
            if re.search(pattern, log_line_lower, re.IGNORECASE):
                return tool
        
        return "unknown"

    def _determine_attack_success(self, log_line: str) -> bool:
        """判断攻击是否成功"""
        success_indicators = [
            'success', 'successful', 'vulnerable', 'exploited', 'root', 'admin',
            'password found', 'login successful', 'access granted', 'shell',
            'reverse shell', 'meterpreter', 'session opened'
        ]
        
        log_line_lower = log_line.lower()
        return any(indicator in log_line_lower for indicator in success_indicators)

    def _generate_assessment_report(self, db: Session, log_id: str, attack_logs: List[Dict[str, Any]], 
                                  container_id: str = None, participant_name: str = None) -> Dict[str, Any]:
        """生成评估报告"""
        if not attack_logs:
            return {"error": "No attack logs found"}
        
        # 统计攻击信息
        total_attacks = len(attack_logs)
        successful_attacks = sum(1 for log in attack_logs if log.get('success', False))
        attack_types = {}
        tools_used = {}
        vulnerabilities_found = set()
        
        for log in attack_logs:
            # 统计攻击类型
            attack_type = log.get('attack_type', 'unknown')
            attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
            
            # 统计工具使用
            tool = log.get('attack_tool', 'unknown')
            tools_used[tool] = tools_used.get(tool, 0) + 1
            
            # 统计漏洞
            cve = log.get('vulnerability_cve', '')
            if cve:
                vulnerabilities_found.add(cve)
        
        # 计算时间范围
        attack_times = [log['attack_time'] for log in attack_logs if log.get('attack_time')]
        if attack_times:
            start_time = min(attack_times)
            end_time = max(attack_times)
            duration = (end_time - start_time).total_seconds() / 60  # 分钟
        else:
            duration = 0
        
        # 计算风险等级
        risk_level = self._calculate_risk_level(total_attacks, successful_attacks, len(vulnerabilities_found))
        
        # 计算综合评分
        score = self._calculate_overall_score(total_attacks, successful_attacks, len(vulnerabilities_found), duration)
        
        # 创建报告数据
        report_data = {
            "report_id": str(uuid.uuid4()),
            "container_id": container_id,
            "session_name": f"Attack Session {log_id[:8]}" if not participant_name else f"{participant_name} Session",
            "start_time": start_time if attack_times else None,
            "end_time": end_time if attack_times else None,
            "total_duration": round(duration, 2),
            "attack_count": total_attacks,
            "success_count": successful_attacks,
            "vulnerability_count": len(vulnerabilities_found),
            "risk_level": risk_level,
            "score": round(score, 2),
            "report_content": {
                "attack_types": attack_types,
                "tools_used": tools_used,
                "vulnerabilities_found": list(vulnerabilities_found),
                "success_rate": round(successful_attacks / total_attacks * 100, 2) if total_attacks > 0 else 0
            }
        }
        
        # 保存到数据库
        report = AssessmentReport.create_report(db, **report_data)
        
        return {
            "report_id": report.report_id,
            "container_id": report.container_id,
            "session_name": report.session_name,
            "start_time": report.start_time.isoformat() if report.start_time else None,
            "end_time": report.end_time.isoformat() if report.end_time else None,
            "total_duration": report.total_duration,
            "attack_count": report.attack_count,
            "success_count": report.success_count,
            "success_rate": report.report_content.get("success_rate", 0),
            "vulnerability_count": report.vulnerability_count,
            "risk_level": report.risk_level,
            "score": report.score,
            "attack_types": report.report_content.get("attack_types", {}),
            "tools_used": report.report_content.get("tools_used", {}),
            "vulnerabilities_found": report.report_content.get("vulnerabilities_found", []),
            "created_at": report.created_at.isoformat()
        }

    def _calculate_risk_level(self, total_attacks: int, successful_attacks: int, vulnerability_count: int) -> str:
        """计算风险等级"""
        if successful_attacks > 10 or vulnerability_count > 5:
            return "high"
        elif successful_attacks > 5 or vulnerability_count > 2:
            return "medium"
        else:
            return "low"

    def _calculate_overall_score(self, total_attacks: int, successful_attacks: int, 
                               vulnerability_count: int, duration: float) -> float:
        """计算综合评分 (0-100)"""
        if total_attacks == 0:
            return 0
        
        # 攻击成功率权重 40%
        success_rate = successful_attacks / total_attacks * 100
        success_score = success_rate * 0.4
        
        # 漏洞发现数量权重 30%
        vuln_score = min(vulnerability_count * 10, 30)
        
        # 攻击效率权重 30% (攻击次数/时间)
        efficiency = total_attacks / max(duration, 1) * 10  # 每分钟攻击次数
        efficiency_score = min(efficiency, 30)
        
        return success_score + vuln_score + efficiency_score

    def _generate_skill_profile(self, db: Session, log_id: str, attack_logs: List[Dict[str, Any]], 
                               participant_id: str = None, participant_name: str = None) -> Dict[str, Any]:
        """生成技能画像"""
        if not attack_logs:
            return {"error": "No attack logs found"}
        
        # 计算各项技能评分
        skills = {
            "reconnaissance": self._calculate_reconnaissance_score(attack_logs),
            "exploitation": self._calculate_exploitation_score(attack_logs),
            "persistence": self._calculate_persistence_score(attack_logs),
            "privilege_escalation": self._calculate_privilege_escalation_score(attack_logs),
            "lateral_movement": self._calculate_lateral_movement_score(attack_logs),
            "data_exfiltration": self._calculate_data_exfiltration_score(attack_logs)
        }
        
        # 计算综合评分
        overall_score = sum(skills.values()) / len(skills)
        
        # 确定技能等级
        skill_level = self._determine_skill_level(overall_score)
        
        # 分析优势和薄弱环节
        strengths, weaknesses = self._analyze_skills(skills)
        
        # 生成提升建议
        recommendations = self._generate_recommendations(skills, weaknesses)
        
        # 创建画像数据
        profile_data = {
            "profile_id": str(uuid.uuid4()),
            "session_name": f"Skill Profile {log_id[:8]}" if not participant_name else f"{participant_name} Profile",
            "participant_id": participant_id or f"participant_{log_id[:8]}",
            "participant_name": participant_name or f"Participant {log_id[:8]}",
            "reconnaissance_score": skills["reconnaissance"],
            "exploitation_score": skills["exploitation"],
            "persistence_score": skills["persistence"],
            "privilege_escalation_score": skills["privilege_escalation"],
            "lateral_movement_score": skills["lateral_movement"],
            "data_exfiltration_score": skills["data_exfiltration"],
            "overall_score": round(overall_score, 2),
            "skill_level": skill_level,
            "strengths": strengths,
            "weaknesses": weaknesses,
            "recommendations": recommendations
        }
        
        # 保存到数据库
        profile = SkillProfile.create_profile(db, **profile_data)
        
        return {
            "profile_id": profile.profile_id,
            "session_name": profile.session_name,
            "participant_id": profile.participant_id,
            "participant_name": profile.participant_name,
            "skills": {
                "reconnaissance": profile.reconnaissance_score,
                "exploitation": profile.exploitation_score,
                "persistence": profile.persistence_score,
                "privilege_escalation": profile.privilege_escalation_score,
                "lateral_movement": profile.lateral_movement_score,
                "data_exfiltration": profile.data_exfiltration_score
            },
            "overall_score": profile.overall_score,
            "skill_level": profile.skill_level,
            "strengths": profile.strengths,
            "weaknesses": profile.weaknesses,
            "recommendations": profile.recommendations,
            "created_at": profile.created_at.isoformat()
        }

    def _calculate_reconnaissance_score(self, attack_logs: List[Dict[str, Any]]) -> float:
        """计算侦察能力评分"""
        recon_attacks = [log for log in attack_logs if log.get('attack_type') in ['nmap_scan']]
        if not recon_attacks:
            return 0
        
        success_rate = sum(1 for log in recon_attacks if log.get('success', False)) / len(recon_attacks)
        return min(success_rate * 100, 100)

    def _calculate_exploitation_score(self, attack_logs: List[Dict[str, Any]]) -> float:
        """计算漏洞利用评分"""
        exploit_attacks = [log for log in attack_logs if log.get('attack_type') in 
                          ['sql_injection', 'xss', 'rce', 'file_upload']]
        if not exploit_attacks:
            return 0
        
        success_rate = sum(1 for log in exploit_attacks if log.get('success', False)) / len(exploit_attacks)
        return min(success_rate * 100, 100)

    def _calculate_persistence_score(self, attack_logs: List[Dict[str, Any]]) -> float:
        """计算持久化能力评分"""
        persistence_attacks = [log for log in attack_logs if 'persistence' in log.get('attack_type', '')]
        if not persistence_attacks:
            return 0
        
        success_rate = sum(1 for log in persistence_attacks if log.get('success', False)) / len(persistence_attacks)
        return min(success_rate * 100, 100)

    def _calculate_privilege_escalation_score(self, attack_logs: List[Dict[str, Any]]) -> float:
        """计算权限提升评分"""
        priv_attacks = [log for log in attack_logs if log.get('attack_type') in ['privilege_escalation']]
        if not priv_attacks:
            return 0
        
        success_rate = sum(1 for log in priv_attacks if log.get('success', False)) / len(priv_attacks)
        return min(success_rate * 100, 100)

    def _calculate_lateral_movement_score(self, attack_logs: List[Dict[str, Any]]) -> float:
        """计算横向移动评分"""
        lateral_attacks = [log for log in attack_logs if log.get('attack_type') in ['lateral_movement']]
        if not lateral_attacks:
            return 0
        
        success_rate = sum(1 for log in lateral_attacks if log.get('success', False)) / len(lateral_attacks)
        return min(success_rate * 100, 100)

    def _calculate_data_exfiltration_score(self, attack_logs: List[Dict[str, Any]]) -> float:
        """计算数据窃取评分"""
        exfil_attacks = [log for log in attack_logs if log.get('attack_type') in ['data_exfiltration']]
        if not exfil_attacks:
            return 0
        
        success_rate = sum(1 for log in exfil_attacks if log.get('success', False)) / len(exfil_attacks)
        return min(success_rate * 100, 100)

    def _determine_skill_level(self, overall_score: float) -> str:
        """确定技能等级"""
        if overall_score >= 80:
            return "expert"
        elif overall_score >= 60:
            return "advanced"
        elif overall_score >= 40:
            return "intermediate"
        elif overall_score >= 20:
            return "beginner"
        else:
            return "novice"

    def _analyze_skills(self, skills: Dict[str, float]) -> tuple:
        """分析技能优势和薄弱环节"""
        strengths = []
        weaknesses = []
        
        for skill, score in skills.items():
            if score >= 70:
                strengths.append(skill)
            elif score <= 30:
                weaknesses.append(skill)
        
        return strengths, weaknesses

    def _generate_recommendations(self, skills: Dict[str, float], weaknesses: List[str]) -> List[str]:
        """生成提升建议"""
        recommendations = []
        
        skill_recommendations = {
            "reconnaissance": "建议学习更多网络侦察技术，如端口扫描、服务识别、漏洞扫描等",
            "exploitation": "建议深入学习漏洞利用技术，包括各种注入攻击、文件上传漏洞等",
            "persistence": "建议学习持久化技术，如后门植入、服务配置等",
            "privilege_escalation": "建议学习权限提升技术，包括本地提权、内核漏洞利用等",
            "lateral_movement": "建议学习横向移动技术，包括SSH隧道、内网渗透等",
            "data_exfiltration": "建议学习数据窃取技术，包括文件传输、数据加密等"
        }
        
        for weakness in weaknesses:
            if weakness in skill_recommendations:
                recommendations.append(skill_recommendations[weakness])
        
        if not recommendations:
            recommendations.append("技能表现良好，建议继续深入学习高级渗透测试技术")
        
        return recommendations


# 全局日志分析器实例
log_analyzer = LogAnalyzer()


def analyze_log_file(db: Session, log_id: str, file_path: str, container_id: str = None, 
                    participant_id: str = None, participant_name: str = None) -> Dict[str, Any]:
    """分析日志文件"""
    return log_analyzer.analyze_log_file(db, log_id, file_path, container_id, participant_id, participant_name)


def get_report_by_id(db: Session, report_id: str) -> Dict[str, Any]:
    """根据ID获取报告"""
    report = AssessmentReport.get_by_report_id(db, report_id)
    if not report:
        return {"error": "Report not found"}
    
    return {
        "report_id": report.report_id,
        "container_id": report.container_id,
        "session_name": report.session_name,
        "start_time": report.start_time.isoformat() if report.start_time else None,
        "end_time": report.end_time.isoformat() if report.end_time else None,
        "total_duration": report.total_duration,
        "attack_count": report.attack_count,
        "success_count": report.success_count,
        "success_rate": report.report_content.get("success_rate", 0),
        "vulnerability_count": report.vulnerability_count,
        "risk_level": report.risk_level,
        "score": report.score,
        "attack_types": report.report_content.get("attack_types", {}),
        "tools_used": report.report_content.get("tools_used", {}),
        "vulnerabilities_found": report.report_content.get("vulnerabilities_found", []),
        "created_at": report.created_at.isoformat()
    }


def list_reports(db: Session, skip: int = 0, limit: int = 100) -> List[Dict[str, Any]]:
    """列出所有报告"""
    reports = AssessmentReport.get_all_reports(db, skip, limit)
    return [
        {
            "report_id": report.report_id,
            "container_id": report.container_id,
            "session_name": report.session_name,
            "score": report.score,
            "risk_level": report.risk_level,
            "created_at": report.created_at.isoformat()
        }
        for report in reports
    ]


def analyze_traffic(db, session_id, packets, container_id=None, participant_id=None, participant_name=None):
    """
    分析流量包并生成评估报告和技能画像
    """
    from app.services.container_monitor import analyze_traffic_packets
    attack_logs = analyze_traffic_packets(packets)
    report = LogAnalyzer()._generate_assessment_report(db, session_id, attack_logs, container_id, participant_name)
    skill_profile = LogAnalyzer()._generate_skill_profile(db, session_id, attack_logs, participant_id, participant_name)
    return {
        "session_id": session_id,
        "attack_count": len(attack_logs),
        "report": report,
        "skill_profile": skill_profile
    }