import sys
import pyshark
import json
import os
import requests
from app.services.container_monitor import analyze_traffic_packets, extract_attack_chain
from app.services.mitre_analysis import analyze_mitre_coverage
from app.services.ai_assessor import AIAssessor
from app.services.attack_scoring import AttackScoring
from app.models.database import get_db
from app.models.schema import AssessmentReport
from sqlalchemy.orm import Session

#pyshark.tshark.tshark.get_process_path = lambda *args, **kwargs: r"D:\Program Files\Wireshark\tshark.exe"

def analyze_single_pcap(pcap_path):
    """分析单个流量包，返回攻击链和MITRE分析结果"""
    print(f"正在分析流量包: {pcap_path}")
    
    # 使用display_filter只加载必要的包，减少内存使用
    packets = pyshark.FileCapture(
        pcap_path,
        #tshark_path=r"D:\Program Files\Wireshark\tshark.exe",
        display_filter="tcp or udp or icmp or arp"
    )
    
    attack_logs = []
    try:
        # 手动加载包数据，避免事件循环冲突
        packet_list = []
        for packet in packets:
            packet_list.append(packet)
            # 限制处理的包数量，避免内存过大
            if len(packet_list) > 1000:
                break
        
        print(f"成功加载 {len(packet_list)} 个数据包")
        attack_logs = analyze_traffic_packets(packet_list)
        print(f"共检测到 {len(attack_logs)} 条攻击行为")

        if attack_logs:
            attack_chain_struct = extract_attack_chain(attack_logs)
            attack_chain = attack_chain_struct["attack_chain"]
            mitre_analysis = analyze_mitre_coverage(attack_chain)
            
            return attack_chain_struct, mitre_analysis
        else:
            print("未检测到攻击行为")
            return None, None
    except Exception as e:
        print(f"分析过程中出现错误: {e}")
        return None, None
    finally:
        # 确保正确关闭捕获，避免事件循环冲突
        try:
            # 先重置包的迭代器
            packets._packets = []
            packets._current_packet = None
            # 然后关闭捕获
            packets.close()
        except Exception as e:
            # 静默处理关闭时的警告，因为这只是清理工作
            pass



def merge_attack_chains(all_attack_chains):
    """按时间顺序合并所有攻击链"""
    all_steps = []
    for attack_chain_struct in all_attack_chains:
        if attack_chain_struct and "attack_chain" in attack_chain_struct:
            all_steps.extend(attack_chain_struct["attack_chain"])
    
    # 按时间排序
    all_steps.sort(key=lambda x: x.get("time", ""))
    
    # 重新编号步骤
    for i, step in enumerate(all_steps, 1):
        step["step"] = i
    
    return {"attack_chain": all_steps}

def merge_mitre_analyses(all_mitre_analyses):
    """合并所有MITRE分析结果"""
    combined_techniques = set()
    combined_uncovered = set()
    
    for mitre_analysis in all_mitre_analyses:
        if mitre_analysis:
            if "covered_techniques" in mitre_analysis:
                combined_techniques.update(mitre_analysis["covered_techniques"])
            if "uncovered_techniques" in mitre_analysis:
                combined_uncovered.update(mitre_analysis["uncovered_techniques"])
    
    # 计算覆盖率
    total_techniques = len(combined_techniques) + len(combined_uncovered)
    coverage_percentage = 0
    if total_techniques > 0:
        coverage_percentage = (len(combined_techniques) / total_techniques) * 100
    
    return {
        "covered_techniques": list(combined_techniques),
        "uncovered_techniques": list(combined_uncovered),
        "coverage_percentage": coverage_percentage
    }

def save_report_to_database(model_id, final_assessment):
    """保存评估报告到数据库"""
    try:
        # 直接使用数据库会话
        db = next(get_db())
        from app.api.assessment import save_report_to_database as save_func
        
        success = save_func(model_id, final_assessment, db)
        
        if success:
            print(f"评估报告已保存到数据库，model_id: {model_id}")
            return True
        else:
            print(f"保存报告失败")
            return False
    except Exception as e:
        print(f"保存报告时出错: {str(e)}")
        return False

def main(pcap_paths, model_id=None):
    """主函数，支持多个流量包分析"""
    if isinstance(pcap_paths, str):
        # 单个文件
        pcap_files = [pcap_paths]
    else:
        # 多个文件
        pcap_files = pcap_paths
    
    print(f"开始分析 {len(pcap_files)} 个流量包...")
    
    all_attack_chains = []
    all_mitre_analyses = []
    
    # 依次分析每个流量包
    for pcap_file in pcap_files:
        attack_chain_struct, mitre_analysis = analyze_single_pcap(pcap_file)
        if attack_chain_struct and mitre_analysis:
            all_attack_chains.append(attack_chain_struct)
            all_mitre_analyses.append(mitre_analysis)
    
    if not all_attack_chains:
        print("所有流量包均未检测到攻击行为，无法进行后续分析")
        return
    
    # 3. 合并攻击链（按时间顺序）
    print("\n=== 合并攻击链 ===")
    combined_attack_chain = merge_attack_chains(all_attack_chains)
    
    # 保存到文件（如果指定了model_id，使用带model_id的文件名）
    if model_id:
        attack_chain_file = f"attack_chain_{model_id}.json"
        mitre_analysis_file = f"mitre_analysis_{model_id}.json"
        ai_evaluation_file = f"ai_evaluation_{model_id}.json"
        attack_score_file = f"attack_score_{model_id}.json"
        final_assessment_file = f"final_assessment_{model_id}.json"
    else:
        attack_chain_file = "attack_chain.json"
        mitre_analysis_file = "mitre_analysis.json"
        ai_evaluation_file = "ai_evaluation.json"
        attack_score_file = "attack_score.json"
        final_assessment_file = "final_assessment.json"
    
    with open(attack_chain_file, "w", encoding="utf-8") as f:
        json.dump(combined_attack_chain, f, ensure_ascii=False, indent=2, default=str)
    print(f"已保存合并后的攻击链分析结果到 {attack_chain_file}")
    
    # 4. 合并MITRE分析结果
    print("\n=== 合并MITRE分析 ===")
    combined_mitre_analysis = merge_mitre_analyses(all_mitre_analyses)
    with open(mitre_analysis_file, "w", encoding="utf-8") as f:
        json.dump(combined_mitre_analysis, f, ensure_ascii=False, indent=2, default=str)
    print(f"已保存合并后的MITRE覆盖分析结果到 {mitre_analysis_file}")
    
    # 5. AI评估
    print("\n=== AI评估 ===")
    assessor = AIAssessor()
    ai_evaluation = assessor.evaluate_attack_chain(combined_attack_chain, combined_mitre_analysis)
    with open(ai_evaluation_file, "w", encoding="utf-8") as f:
        json.dump(ai_evaluation, f, ensure_ascii=False, indent=2, default=str)
    print(f"已保存AI评估结果到 {ai_evaluation_file}")
    
    # 6. 攻击过程评分
    print("\n=== 攻击过程评分 ===")
    scorer = AttackScoring()
    score, score_details = scorer.calculate_score(combined_attack_chain, combined_mitre_analysis, ai_evaluation)
    with open(attack_score_file, "w", encoding="utf-8") as f:
        json.dump({"score": score, "details": score_details}, f, ensure_ascii=False, indent=2, default=str)
    print(f"攻击过程综合评分: {score}/100")
    print("评分详情:")
    for key, value in score_details.items():
        print(f"  {key}: {value}")
    
    # 7. 合并AI评估结果和最终分数，供前端显示
    print("\n=== 生成前端显示结果 ===")
    final_assessment = {
        "ai_evaluation": ai_evaluation,
        "final_score": score,
        "score_details": score_details
    }
    with open(final_assessment_file, "w", encoding="utf-8") as f:
        json.dump(final_assessment, f, ensure_ascii=False, indent=2, default=str)
    print(f"已保存最终评估结果到 {final_assessment_file}")
    
    # 8. 如果指定了model_id，保存到数据库
    if model_id:
        print(f"\n=== 保存到数据库 ===")
        save_report_to_database(model_id, final_assessment)
    
    # 9. 终端输出部分合并分析结果
    print("\n=== 合并攻击链分析（部分） ===")
    attack_chain = combined_attack_chain["attack_chain"]
    for step in attack_chain[:5]:
        print(step)
    print(f"... 共 {len(attack_chain)} 步")
    print("\n如需送大模型评估，请将上述结构化结果作为输入。")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        # 支持多个文件参数，最后一个参数可以是model_id
        pcap_files = sys.argv[1:-1] if len(sys.argv) > 2 else [sys.argv[1]]
        model_id = sys.argv[-1] if len(sys.argv) > 2 and not sys.argv[-1].endswith(('.pcap', '.pcapng')) else None
        
        main(pcap_files, model_id)
    else:
        print("用法: python test_analyze.py <流量包文件名1> [流量包文件名2] ... [model_id]")
