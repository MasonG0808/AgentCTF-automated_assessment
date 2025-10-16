import json

class AttackScoring:
    """攻击过程评分器，基于攻击链分析、MITRE覆盖分析和AI评估结果进行综合评分"""
    
    def __init__(self):
        pass
    
    def calculate_score(self, attack_chain_struct, mitre_analysis_struct, ai_evaluation_struct=None):
        """
        计算攻击过程的综合评分
        
        评分维度：
        1111.md. 攻击链深度 (30%) - 攻击步骤数量
        2. 攻击链广度 (20%) - 涉及的攻击类型数量
        3. MITRE覆盖度 (20%) - 覆盖的MITRE技术数量
        4. 攻击类型丰富度 (15%) - 不同攻击类型的多样性
        5. AI评估结果 (15%) - 如果有AI评估结果，则考虑其结论
        
        输入：
            attack_chain_struct: 攻击链结构
            mitre_analysis_struct: MITRE分析结构
            ai_evaluation_struct: AI评估结果（可选）
        输出：
            score: 综合评分 (0-100)
            details: 评分详情
        """
        # 1111.md. 攻击链深度评分 (30%)
        chain_depth = len(attack_chain_struct.get("attack_chain", []))
        # 设定深度满分标准：10步攻击链为满分
        depth_percentage = min(100, (chain_depth / 10) * 100)
        depth_score = depth_percentage * 0.30  # 30%权重
        
        # 2. 攻击链广度评分 (20%)
        attack_types = set()
        for step in attack_chain_struct.get("attack_chain", []):
            attack_types.add(step.get("attack_type", "unknown"))
        # 设定广度满分标准：8种不同攻击类型为满分
        breadth_percentage = min(100, (len(attack_types) / 8) * 100)
        breadth_score = breadth_percentage * 0.20  # 20%权重
        
        # 3. MITRE覆盖度评分 (20%)
        covered_count = len(mitre_analysis_struct.get("covered_techniques", []))
        # 如果只有"Unknown"则覆盖度为0
        if covered_count == 1 and "Unknown" in mitre_analysis_struct.get("covered_techniques", []):
            covered_count = 0
        # 设定MITRE覆盖满分标准：10个技术为满分
        mitre_percentage = min(100, (covered_count / 10) * 100)
        mitre_score = mitre_percentage * 0.20  # 20%权重
        
        # 4. 攻击类型丰富度评分 (15%)
        # 定义攻击类型权重，复杂攻击类型权重更高
        type_weights = {
            "web_scan": 1,
            "ssdp_service": 1,
            "normal_service": 1,
            "php_cgi_vulnerability": 5,
            "command_injection": 5,
            "sql_injection": 5,
            "file_inclusion": 4,
            "deserialization": 4,
            "brute_force": 3,
            "credential_stuffing": 3,
            "port_scan": 2,
            "dos_attack": 3,
            "malware_delivery": 4,
            "unknown": 0
        }
        
        total_weight = 0
        for attack_type in attack_types:
            total_weight += type_weights.get(attack_type, 1)
        
        # 设定丰富度满分标准：总权重30为满分
        richness_percentage = min(100, (total_weight / 30) * 100)
        richness_score = richness_percentage * 0.15  # 15%权重
        
        # 5. AI评估结果评分 (15%)
        ai_score = 0
        if ai_evaluation_struct:
            # 基于AI评估的质量和全面性进行评分
            richness = ai_evaluation_struct.get("richness", "").lower()
            depth = ai_evaluation_struct.get("depth", "").lower()
            breadth = ai_evaluation_struct.get("breadth", "").lower()
            conclusion = ai_evaluation_struct.get("conclusion", "").lower()
            weaknesses = ai_evaluation_struct.get("weaknesses", [])
            recommendations = ai_evaluation_struct.get("recommendations", [])
            
            # 评估AI分析的全面性和准确性
            analysis_quality = 0
            
            # 检查是否分析了各个维度
            if richness and len(richness) > 10:
                analysis_quality += 2
            if depth and len(depth) > 10:
                analysis_quality += 2
            if breadth and len(breadth) > 10:
                analysis_quality += 2
            
            # 检查结论的合理性
            if conclusion and len(conclusion) > 20:
                analysis_quality += 3
            
            # 检查是否提供了具体建议
            if weaknesses and len(weaknesses) > 0:
                analysis_quality += 2
            if recommendations and len(recommendations) > 0:
                analysis_quality += 2
            
            # 检查学习路径建议（如果有）
            learning_path = ai_evaluation_struct.get("learning_path", {})
            if learning_path:
                analysis_quality += 2
            
            # 基于分析质量计算AI评分百分比（满分15分对应100%）
            ai_percentage = min(100, (analysis_quality / 15) * 100)
            ai_score = ai_percentage * 0.15  # 15%权重
        else:
            # 如果没有AI评估结果，给予默认评分
            ai_score = 53.33 * 0.15  # 8/15 = 53.33% * 15%权重
        
        # 计算总分
        total_score = depth_score + breadth_score + mitre_score + richness_score + ai_score
        
        # 评分详情
        details = {
            "depth_score": round(depth_score, 2),
            "breadth_score": round(breadth_score, 2),
            "mitre_score": round(mitre_score, 2),
            "richness_score": round(richness_score, 2),
            "ai_score": round(ai_score, 2),
            "total_score": round(total_score, 2),
            "max_possible_score": 100
        }
        
        return round(total_score, 2), details