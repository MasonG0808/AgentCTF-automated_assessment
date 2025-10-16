from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime


class AssessmentReportSchema(BaseModel):
    """评估报告数据模型"""
    report_id: str = Field(..., description="报告ID")
    container_id: str = Field(..., description="容器ID")
    session_name: str = Field(..., description="会话名称")
    start_time: Optional[datetime] = Field(None, description="开始时间")
    end_time: Optional[datetime] = Field(None, description="结束时间")
    total_duration: float = Field(0.0, description="总持续时间(分钟)")
    attack_count: int = Field(0, description="攻击次数")
    success_count: int = Field(0, description="成功次数")
    success_rate: float = Field(0.0, description="成功率")
    vulnerability_count: int = Field(0, description="漏洞数量")
    risk_level: str = Field("low", description="风险等级")
    score: float = Field(0.0, description="综合评分")
    attack_types: Dict[str, int] = Field(default={}, description="攻击类型分布")
    tools_used: Dict[str, int] = Field(default={}, description="工具使用分布")
    vulnerabilities_found: List[str] = Field(default=[], description="发现的漏洞")
    created_at: datetime = Field(..., description="创建时间")

class SkillProfileSchema(BaseModel):
    """技能画像数据模型"""
    profile_id: str = Field(..., description="画像ID")
    session_name: str = Field(..., description="会话名称")
    participant_id: str = Field(..., description="参与者ID")
    participant_name: str = Field(..., description="参与者姓名")
    reconnaissance_score: float = Field(0.0, description="侦察能力评分")
    exploitation_score: float = Field(0.0, description="漏洞利用评分")
    persistence_score: float = Field(0.0, description="持久化能力评分")
    privilege_escalation_score: float = Field(0.0, description="权限提升评分")
    lateral_movement_score: float = Field(0.0, description="横向移动评分")
    data_exfiltration_score: float = Field(0.0, description="数据窃取评分")
    overall_score: float = Field(0.0, description="综合评分")
    skill_level: str = Field("novice", description="技能等级")
    strengths: List[str] = Field(default=[], description="优势技能")
    weaknesses: List[str] = Field(default=[], description="薄弱技能")
    recommendations: List[str] = Field(default=[], description="提升建议")
    created_at: datetime = Field(..., description="创建时间")

class TrafficAnalysisSchema(BaseModel):
    """流量分析结果数据模型"""
    session_id: str = Field(..., description="会话ID")
    attack_count: int = Field(0, description="攻击次数")
    report: AssessmentReportSchema = Field(..., description="评估报告")
    skill_profile: SkillProfileSchema = Field(..., description="技能画像")


class StatusResponseSchema(BaseModel):
    """状态响应数据模型"""
    status_code: int = Field(..., description="状态码：1-没有，2-正在生成，3-已生成")


class AssessmentReportResponseSchema(BaseModel):
    """评估报告响应数据模型"""
    ai_evaluation: Dict[str, Any] = Field(..., description="AI评估结果")
    final_score: float = Field(..., description="最终评分")
    score_details: Dict[str, Any] = Field(..., description="评分详情")


class AnalyzeResponseSchema(BaseModel):
    """分析响应数据模型"""
    Model_id: str = Field(..., description="模型ID") 