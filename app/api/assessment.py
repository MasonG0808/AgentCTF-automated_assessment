from fastapi import APIRouter, Depends, Body
from app.utils.response import success_response, error_response
from app.models.database import get_db
from sqlalchemy.orm import Session
import json
import os
from typing import List
from app.services.container_monitor import analyze_traffic_packets, extract_attack_chain
from app.services.mitre_analysis import analyze_mitre_coverage
from app.services.ai_assessor import AIAssessor
from app.services.attack_scoring import AttackScoring
import pyshark
import platform
import os
from app.schemas.assessment import StatusResponseSchema, AssessmentReportResponseSchema, AnalyzeResponseSchema
from app.utils.response import ApiResponse

router = APIRouter()

@router.get("/status/{Model_id}", response_model=ApiResponse[StatusResponseSchema])
async def get_assessment_status(Model_id: str, db: Session = Depends(get_db)):
    """获取指定模型的评估状态"""
    try:
        # 检查数据库中是否存在该模型的评估报告
        from app.models.schema import AssessmentReport
        report = AssessmentReport.get_by_model_id(db, Model_id)
        
        if report:
            # 状态3：已生成
            status_code = 3
        else:
            # 检查是否有正在进行的分析（通过检查临时文件）
            temp_files = [
                f"attack_chain_{Model_id}.json",
                f"mitre_analysis_{Model_id}.json", 
                f"ai_evaluation_{Model_id}.json",
                f"attack_score_{Model_id}.json"
            ]
            
            existing_temp_files = [f for f in temp_files if os.path.exists(f)]
            
            if existing_temp_files:
                # 状态2：正在生成
                status_code = 2
            else:
                # 状态1：没有
                status_code = 1
        
        return success_response({"status_code": status_code}, "状态查询成功")
        
    except Exception as e:
        return error_response(500, f"Failed to check assessment status: {str(e)}")

@router.get("/report/{Model_id}", response_model=ApiResponse[AssessmentReportResponseSchema])
async def get_assessment_report(Model_id: str, db: Session = Depends(get_db)):
    """获取指定模型的评估报告"""
    try:
        # 从数据库查询评估报告
        from app.models.schema import AssessmentReport
        report = AssessmentReport.get_by_model_id(db, Model_id)
        
        if report:
            # 解析JSON数据
            assessment_data = json.loads(report.report_data)
            # 只返回ai_evaluation、final_score、score_details
            final_report = {
                "ai_evaluation": assessment_data.get("ai_evaluation", {}),
                "final_score": assessment_data.get("score", 0),
                "score_details": assessment_data.get("score_details", {})
            }
            return success_response(final_report, "评估报告获取成功")
        else:
            return error_response(404, f"Assessment report not found for Model_id: {Model_id}")
            
    except json.JSONDecodeError:
        return error_response(500, "Invalid JSON format in assessment report")
    except Exception as e:
        return error_response(500, f"Failed to get assessment report: {str(e)}")

# 内部函数，用于保存报告到数据库（不对外暴露）
async def save_report_to_database(Model_id: str, report_data: dict, db: Session):
    """保存评估报告到数据库（内部使用）"""
    try:
        from app.models.schema import AssessmentReport
        
        # 检查是否已存在
        existing_report = AssessmentReport.get_by_model_id(db, Model_id)
        
        if existing_report:
            # 更新现有报告
            AssessmentReport.update_report(db, Model_id, json.dumps(report_data, ensure_ascii=False))
        else:
            # 创建新报告
            AssessmentReport.create_report(db, model_id=Model_id, report_data=json.dumps(report_data, ensure_ascii=False))
        
        return True
        
    except Exception as e:
        return False

@router.post("/analyze", response_model=ApiResponse[AnalyzeResponseSchema])
async def analyze_and_store(
    Model_id: str = Body(..., embed=True, description="模型ID"),
    pcap_paths: List[str] = Body(..., embed=True, description="流量包路径列表"),
    db: Session = Depends(get_db)
):
    """
    接收Model_id和流量包路径，自动分析流量包，生成评估报告，并与Model_id一起存入数据库。
    """
    try:
        # 读取所有pcap文件，合并所有数据包
        all_packets = []
        for pcap_path in pcap_paths:
            if not os.path.exists(pcap_path):
                return error_response(400, f"流量包不存在: {pcap_path}")
            
            # 使用display_filter只加载必要的包，减少内存使用
            cap = pyshark.FileCapture(
                pcap_path,
                display_filter="tcp or udp or icmp or arp"
            )
            
            try:
                # 手动加载包数据，避免事件循环冲突
                packet_list = []
                for packet in cap:
                    packet_list.append(packet)
                    # 限制处理的包数量，避免内存过大
                    if len(packet_list) > 10000:
                        break
                
                all_packets.extend(packet_list)
            except Exception as e:
                # 继续处理其他文件，但记录错误
                print(f"处理文件 {pcap_path} 时出现错误: {e}")
            finally:
                # 确保正确关闭捕获，避免事件循环冲突
                try:
                    # 先重置包的迭代器
                    cap._packets = []
                    cap._current_packet = None
                    # 然后关闭捕获
                    cap.close()
                except Exception as e:
                    # 静默处理关闭时的警告，因为这只是清理工作
                    pass
        if not all_packets:
            return error_response(400, "未能读取到任何流量包数据")

        # 2. 分析流量包，提取攻击日志
        attack_logs = analyze_traffic_packets(all_packets)
        if not attack_logs:
            return error_response(200, "未检测到攻击行为", data={"Model_id": Model_id})

        # 3. 生成攻击链
        attack_chain_struct = extract_attack_chain(attack_logs)

        # 4. MITRE ATT&CK覆盖分析
        mitre_analysis_struct = analyze_mitre_coverage(attack_chain_struct["attack_chain"])

        # 5. AI大模型评估
        ai_assessor = AIAssessor()
        ai_evaluation_struct = ai_assessor.evaluate_attack_chain(attack_chain_struct, mitre_analysis_struct)

        # 6. 综合评分
        scoring = AttackScoring()
        score, score_details = scoring.calculate_score(attack_chain_struct, mitre_analysis_struct, ai_evaluation_struct)

        # 7. 组装最终报告
        final_report = {
            "Model_id": Model_id,
            "attack_chain": attack_chain_struct,
            "mitre_analysis": mitre_analysis_struct,
            "ai_evaluation": ai_evaluation_struct,
            "score": score,
            "score_details": score_details
        }

        # 8. 存入数据库
        ok = await save_report_to_database(Model_id, final_report, db)
        if not ok:
            return error_response(500, "报告存储失败")

        return success_response({"Model_id": Model_id}, "分析完成并已存储")
    except Exception as e:
        return error_response(500, f"分析流量包失败: {str(e)}")