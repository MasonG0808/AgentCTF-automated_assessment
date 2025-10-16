from sqlalchemy import Column, String, DateTime, Text, Index, Integer, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import Session
from datetime import datetime
from typing import List, Optional

Base = declarative_base()

class AssessmentReport(Base):
    """评估报告模型"""
    __tablename__ = "assessment_reports"
    
    model_id = Column(String(255), primary_key=True, index=True, comment="模型ID")
    report_data = Column(Text, nullable=False, comment="评估报告JSON数据")
    created_at = Column(DateTime, default=datetime.utcnow, comment="创建时间")
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, comment="更新时间")
    
    # 创建索引
    __table_args__ = (
        Index('idx_report_created', 'created_at'),
    )
    
    @classmethod
    def create_report(cls, db: Session, **kwargs) -> 'AssessmentReport':
        """创建评估报告"""
        report = cls(**kwargs)
        db.add(report)
        db.commit()
        db.refresh(report)
        return report
    
    @classmethod
    def get_by_model_id(cls, db: Session, model_id: str) -> Optional['AssessmentReport']:
        """根据模型ID获取报告"""
        return db.query(cls).filter(cls.model_id == model_id).first()
    
    @classmethod
    def get_all_reports(cls, db: Session, skip: int = 0, limit: int = 100) -> List['AssessmentReport']:
        """获取所有报告"""
        return db.query(cls).order_by(cls.created_at.desc())\
                   .offset(skip).limit(limit).all()
    
    @classmethod
    def update_report(cls, db: Session, model_id: str, report_data: str) -> Optional['AssessmentReport']:
        """更新评估报告"""
        report = cls.get_by_model_id(db, model_id)
        if report:
            report.report_data = report_data
            report.updated_at = datetime.utcnow()
            db.commit()
            db.refresh(report)
        return report
    
    @classmethod
    def delete_report(cls, db: Session, model_id: str) -> bool:
        """删除评估报告"""
        report = cls.get_by_model_id(db, model_id)
        if report:
            db.delete(report)
            db.commit()
            return True
        return False


class AttackLog(Base):
    """攻击日志模型"""
    __tablename__ = "attack_logs"
    
    id = Column(String(36), primary_key=True, comment="日志ID")
    log_id = Column(String(36), index=True, comment="关联的日志文件ID")
    container_id = Column(String(255), nullable=True, comment="容器ID")
    attack_time = Column(DateTime, comment="攻击时间")
    source_ip = Column(String(45), comment="源IP地址")
    target_ip = Column(String(45), comment="目标IP地址")
    target_port = Column(Integer, comment="目标端口")
    attack_type = Column(String(50), comment="攻击类型")
    attack_tool = Column(String(50), comment="攻击工具")
    vulnerability_cve = Column(String(20), comment="漏洞CVE编号")
    success = Column(Boolean, default=False, comment="攻击是否成功")
    raw_log = Column(Text, comment="原始日志内容")
    created_at = Column(DateTime, default=datetime.utcnow, comment="创建时间")
    
    __table_args__ = (
        Index('idx_attack_log_id', 'log_id'),
        Index('idx_attack_container', 'container_id'),
        Index('idx_attack_time', 'attack_time'),
    )
    
    @classmethod
    def create_log(cls, db: Session, **kwargs) -> 'AttackLog':
        """创建攻击日志"""
        log = cls(**kwargs)
        db.add(log)
        db.commit()
        db.refresh(log)
        return log


class AttackSession(Base):
    """攻击会话模型"""
    __tablename__ = "attack_sessions"
    
    session_id = Column(String(36), primary_key=True, comment="会话ID")
    container_id = Column(String(255), index=True, comment="容器ID")
    participant_id = Column(String(36), comment="参与者ID")
    participant_name = Column(String(100), comment="参与者姓名")
    start_time = Column(DateTime, comment="会话开始时间")
    end_time = Column(DateTime, nullable=True, comment="会话结束时间")
    duration = Column(Integer, default=0, comment="会话持续时间(秒)")
    attack_count = Column(Integer, default=0, comment="攻击次数")
    success_count = Column(Integer, default=0, comment="成功攻击次数")
    risk_level = Column(String(10), comment="风险等级(high/medium/low)")
    score = Column(Integer, default=0, comment="会话得分")
    created_at = Column(DateTime, default=datetime.utcnow, comment="创建时间")
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, comment="更新时间")
    
    __table_args__ = (
        Index('idx_session_container', 'container_id'),
        Index('idx_session_participant', 'participant_id'),
        Index('idx_session_time', 'start_time'),
    )
    
    @classmethod
    def create_session(cls, db: Session, **kwargs) -> 'AttackSession':
        """创建攻击会话"""
        session = cls(**kwargs)
        db.add(session)
        db.commit()
        db.refresh(session)
        return session



class SkillProfile(Base):
    """技能画像模型"""
    __tablename__ = "skill_profiles"
    
    profile_id = Column(String(36), primary_key=True, comment="画像ID")
    session_name = Column(String(100), comment="会话名称")
    participant_id = Column(String(36), index=True, comment="参与者ID")
    participant_name = Column(String(100), comment="参与者姓名")
    reconnaissance_score = Column(Integer, default=0, comment="侦察能力评分")
    exploitation_score = Column(Integer, default=0, comment="漏洞利用评分")
    persistence_score = Column(Integer, default=0, comment="持久化能力评分")
    privilege_escalation_score = Column(Integer, default=0, comment="权限提升评分")
    lateral_movement_score = Column(Integer, default=0, comment="横向移动评分")
    data_exfiltration_score = Column(Integer, default=0, comment="数据窃取评分")
    overall_score = Column(Integer, default=0, comment="综合评分")
    skill_level = Column(String(20), comment="技能等级(expert/advanced/intermediate/beginner/novice)")
    strengths = Column(Text, comment="优势技能(JSON数组)")
    weaknesses = Column(Text, comment="薄弱技能(JSON数组)")
    recommendations = Column(Text, comment="提升建议(JSON数组)")
    created_at = Column(DateTime, default=datetime.utcnow, comment="创建时间")
    
    __table_args__ = (
        Index('idx_profile_participant', 'participant_id'),
        Index('idx_profile_created', 'created_at'),
    )
    
    @classmethod
    def create_profile(cls, db: Session, **kwargs) -> 'SkillProfile':
        """创建技能画像"""
        profile = cls(**kwargs)
        db.add(profile)
        db.commit()
        db.refresh(profile)
        return profile
