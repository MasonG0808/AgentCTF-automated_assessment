import json
import os
import re
from langchain_community.chat_models import ChatOpenAI
from langchain.schema import SystemMessage, HumanMessage

class AIAssessor:
    """AI评估器，仅对本地规则分析后的结构化结果进行高阶总结"""
    def __init__(self, api_key: str = None, model: str = "deepseek-chat"):
        self.api_key = api_key or os.getenv("DEEPSEEK_API_KEY") or "sk-9d241e092a3a4b4796b7fad07394d1dd"
        self.model = model
        self.llm = ChatOpenAI(
            openai_api_key=self.api_key,
            openai_api_base="https://api.deepseek.com/v1",
            model_name=self.model,
            temperature=0.3,
            max_tokens=2048,
        )

    def _langchain_json(self, prompt: str) -> dict:
        messages = [
            SystemMessage(content="你是一个专业的网络安全评估专家。请严格只输出JSON格式，不要包含任何其他文本或解释。"),
            HumanMessage(content=prompt)
        ]
        result = self.llm.invoke(messages)
        content = result.content
        try:
            return json.loads(content)
        except Exception:
            content_fixed = re.sub(r"```json|```", "", content).strip()
            content_fixed = re.sub(r",(\s*[}}\]])", r"\1", content_fixed)
            match = re.search(r"\{.*\}", content_fixed, re.DOTALL)
            if match:
                content_fixed = match.group(0)
            try:
                return json.loads(content_fixed)
            except Exception:
                return {"raw_response": content}

    def evaluate_attack_chain(self, attack_chain_struct, mitre_analysis_struct=None):
        """
        输入：
            attack_chain_struct: 由本地规则分析得到的攻击链结构（如extract_attack_chain输出）
            mitre_analysis_struct: 由本地MITRE分析得到的结构（可选）
        输出：
            大模型对攻击手段丰富性、建议、薄弱环节的结构化JSON（针对学生用户）
        """
        prompt = f"""
你是一个网络攻防演练评估专家，专门为学习网络安全的学生提供评估和建议。请根据以下攻击链结构化数据（每步含时间、攻击类型、TTP等）和MITRE ATT&CK覆盖分析结果，从学生学习和成长的角度进行判断：

1. 攻击手段是否丰富（如涉及多个阶段/多种技术/多样化TTP）？
2. 攻击链的深度和广度是否足够？
3. 主要薄弱环节和改进建议。
4. 针对学生群体的学习方向建议（包括相关技术学习路径、实践建议等）。
5. 给出整体评估结论，鼓励学生继续学习和实践。

请以如下JSON格式输出（字段名用英文，内容全部用中文）：
{{
  "richness": "攻击手段丰富性分析",
  "depth": "攻击链深度分析", 
  "breadth": "攻击链广度分析",
  "weaknesses": ["主要薄弱环节列表"],
  "recommendations": ["改进建议列表"],
  "learning_path": {{
    "related_technologies": ["相关技术领域列表"],
    "practice_and_skills": ["实践建议和技能发展方向"],
    "learning_resources": ["推荐学习资源（书籍、课程、视频等）"]
  }},
  "conclusion": "整体评估结论（包含对学生学习建议）"
}}

下面是攻击链数据：
{json.dumps(attack_chain_struct, ensure_ascii=False, indent=2, default=str)}
"""
        if mitre_analysis_struct:
            prompt += f"\n下面是MITRE ATT&CK覆盖分析结果：\n{json.dumps(mitre_analysis_struct, ensure_ascii=False, indent=2, default=str)}"
        prompt += "\n请严格只输出JSON，不要输出多余的解释或注释。重点关注学生的学习需求和成长路径。"
        return self._langchain_json(prompt) 
