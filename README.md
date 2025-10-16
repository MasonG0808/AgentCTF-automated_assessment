# Attack Monitor Backend

本项目为自动化攻防演练评估平台后端，支持多流量包分析、攻击检测、AI大模型自动评估与评分，并为前端提供结构化评估结果。

## 主要功能
- **多流量包分析**：支持同时分析多个 pcap/pcapng 流量包，自动合并攻击链。
- **攻击检测与链构建**：基于本地规则，自动识别SQL注入、XSS、RCE、命令注入、暴力破解等多种攻击行为，按时间顺序构建攻击链。
- **MITRE ATT&CK分析**：对攻击链进行MITRE ATT&CK技术覆盖分析，输出覆盖与未覆盖技术。
- **AI大模型评估**：将结构化攻击链、MITRE分析等送入AI大模型，自动生成针对学生的综合安全评估与学习建议。
- **攻击过程评分**：基于攻击链、MITRE覆盖和AI评估结果，对攻击过程进行多维度综合评分。
- **数据库存储**：评估报告自动存储到SQLite数据库，支持按Model_id查询。
- **API服务**：前端可通过API查询评估状态、获取最终报告、发起评估。

---

## 核心API接口

### 1. 发起评估与存储
- **POST /api/assessment/analyze**
  - 参数（JSON）：
    - `Model_id`：评估唯一标识
    - `pcap_paths`：流量包路径列表
  - 功能：自动分析流量包，生成评估报告并存入数据库
  - 返回：
    - 类型：`ApiResponse[AnalyzeResponseSchema]`
    - 示例：
      ```json
      {
        "code": 200,
        "message": "分析完成并已存储",
        "data": {
          "Model_id": "test_assessment_001"
        }
      }
      ```

### 2. 查询评估状态
- **GET /api/assessment/status/{Model_id}**
  - 参数：Model_id（路径参数）
  - 返回：
    - 类型：`ApiResponse[StatusResponseSchema]`
    - 示例：
      ```json
      {
        "code": 200,
        "message": "状态查询成功",
        "data": {
          "status_code": 3
        }
      }
      ```
  - 状态码说明：
    - `status_code: 1` - 未开始（未找到评估报告和临时文件）
    - `status_code: 2` - 进行中（找到部分临时文件）
    - `status_code: 3` - 已完成（数据库中已有评估报告）

### 3. 获取评估报告
- **GET /api/assessment/report/{Model_id}**
  - 参数：Model_id（路径参数）
  - 返回：
    - 类型：`ApiResponse[AssessmentReportResponseSchema]`
    - 示例：
      ```json
      {
        "code": 200,
        "message": "评估报告获取成功",
        "data": {
          "ai_evaluation": {
            "richness": "攻击手段较为单一...",
            "depth": "攻击链深度不足...",
            "breadth": "攻击链广度有限...",
            "weaknesses": ["攻击手段单一，缺乏多样化TTP"],
            "recommendations": ["增加攻击手段的多样性..."],
            "learning_path": {
              "related_technologies": ["网络协议分析", "Web安全"],
              "practice_and_skills": ["模拟完整攻击链的演练"],
              "learning_resources": ["《Metasploit渗透测试指南》"]
            },
            "conclusion": "当前攻击链的丰富性、深度和广度有待提升..."
          },
          "final_score": 77.0,
          "score_details": {
            "depth_score": 30.0,
            "breadth_score": 20.0,
            "mitre_score": 6.0,
            "richness_score": 6.0,
            "ai_score": 15.0,
            "total_score": 77.0,
            "max_possible_score": 100
          }
        }
      }
      ```
    - 错误示例：
      ```json
      {
        "code": 404,
        "message": "Assessment report not found for Model_id: test_001",
        "data": null
      }
      ```

---

## 典型调用流程

### 1. 前端发起评估
```bash
curl -X POST "http://localhost:15555/api/assessment/analyze" \
  -H "Content-Type: application/json" \
  -d '{
    "Model_id": "test_assessment_001",
    "pcap_paths": ["1111.md.pcapng", "2.pcapng", "3.pcapng"]
  }'
```

### 2. 查询评估状态
```bash
curl "http://localhost:15555/api/assessment/status/test_assessment_001"
```

### 3. 获取评估报告
```bash
curl "http://localhost:15555/api/assessment/report/test_assessment_001"
```

---

## 评估全流程逻辑

### 1. 前端/用户发起评估
通过API `/api/assessment/analyze` 提交：
- `Model_id`：评估唯一标识
- `pcap_paths`：流量包路径列表

### 2. 后端自动分析流程
1. **读取流量包**：读取所有pcap文件，合并所有数据包
2. **攻击检测**：调用本地规则分析，提取所有攻击行为，生成结构化攻击日志
3. **攻击链构建**：按时间顺序合并所有攻击行为，构建完整攻击链
4. **MITRE分析**：对攻击链进行MITRE ATT&CK技术覆盖分析，输出覆盖与未覆盖技术
5. **AI评估**：将攻击链和MITRE分析结果送入AI大模型，生成结构化评估建议
6. **综合评分**：基于攻击链深度、广度、MITRE覆盖度、攻击类型丰富度、AI评估等多维度，自动计算综合评分
7. **组装报告**：组装最终评估报告（含Model_id、攻击链、MITRE分析、AI评估、评分等）
8. **存储数据库**：报告自动存入数据库

### 3. 前端查询与展示
- 通过 `/api/assessment/status/{Model_id}` 查询评估进度和状态
- 通过 `/api/assessment/report/{Model_id}` 获取最终结构化评估报告，前端展示

---

## 评估报告结构

```json
{
  "Model_id": "评估唯一标识",
  "attack_chain": {
    "attack_chain": [
      {
        "step": 1,
        "time": "2024-01-01 10:00:00",
        "attack_type": "sql_injection",
        "source_ip": "192.168.1111.md.100",
        "target_ip": "192.168.1111.md.1111.md",
        "target_port": "80",
        "protocol": "TCP",
        "ttp": {
          "tactic": "Initial Access",
          "technique": "T1190",
          "procedure": "SQL注入"
        }
      }
    ]
  },
  "mitre_analysis": {
    "covered_techniques": ["T1190", "T1059"],
    "uncovered_techniques": ["T1078", "T1133"],
    "coverage_percentage": 50.0
  },
  "ai_evaluation": {
    "richness": "攻击手段丰富性分析",
    "depth": "攻击链深度分析",
    "breadth": "攻击链广度分析",
    "weaknesses": ["主要薄弱环节列表"],
    "recommendations": ["改进建议列表"],
    "learning_path": {
      "related_technologies": ["相关技术领域列表"],
      "practice_and_skills": ["实践建议和技能发展方向"],
      "learning_resources": ["推荐学习资源"]
    },
    "conclusion": "整体评估结论"
  },
  "score": 85.5,
  "score_details": {
    "depth_score": 25.5,
    "breadth_score": 18.0,
    "mitre_score": 16.0,
    "richness_score": 12.0,
    "ai_score": 14.0,
    "total_score": 85.5,
    "max_possible_score": 100
  }
}
```

---

## 评估核心逻辑说明

### 1. 流量包分析与攻击链构建
- 使用 `pyshark` 解析所有流量包
- 基于正则表达式和端口规则识别多种攻击类型：
  - SQL注入、XSS、RCE、命令注入
  - 文件包含、反序列化、WebShell
  - 暴力破解、端口扫描、数据泄露
  - PHP CGI漏洞利用等
- 按会话聚合、时间排序，自动构建攻击链

### 2. MITRE ATT&CK分析
- 对攻击链每步映射MITRE TTP（战术、技术、程序）
- 统计覆盖与未覆盖技术
- 计算覆盖率百分比

### 3. AI大模型评估
- 以结构化攻击链和MITRE分析为输入
- 调用大模型API（如DeepSeek），输出结构化JSON评估
- 包括：攻击手段丰富性、攻击链深度/广度、主要薄弱环节、改进建议、学习路径与资源推荐、总体结论

### 4. 综合评分
- **评分维度**：
  - 攻击链深度（30%）：攻击步骤数量
  - 攻击链广度（20%）：涉及的攻击类型数量
  - MITRE覆盖度（20%）：覆盖的MITRE技术数量
  - 攻击类型丰富度（15%）：不同攻击类型的多样性
  - AI评估结果（15%）：AI评估的质量和全面性
- 自动输出总分和各维度详情

---

## 可选：命令行测试工具

### 使用 test_analyze.py 进行独立测试

`test_analyze.py` 是一个独立的命令行工具，用于测试和调试分析功能，不涉及数据库存储。

#### 基本用法
```bash
# 分析单个流量包
python test_analyze.py 1.pcap

# 分析多个流量包
python test_analyze.py 1.pcap 2.pcap 3.pcap

# 分析多个流量包并指定model_id（生成带id的文件名）
python test_analyze.py 1.pcap 2.pcap 3.pcap model_uuid_123
```

#### 分析流程
1. **依次分析每个流量包**：提取攻击行为和MITRE技术
2. **合并攻击链**：按时间顺序合并所有攻击步骤
3. **合并MITRE分析**：汇总所有覆盖和未覆盖的技术
4. **AI评估**：生成针对学生的学习建议和评估
5. **评分计算**：基于多个维度计算综合评分
6. **保存结果**：生成JSON文件（不存入数据库）

#### 输出文件
- `attack_chain_{model_id}.json` - 合并后的攻击链
- `mitre_analysis_{model_id}.json` - 合并后的MITRE分析
- `ai_evaluation_{model_id}.json` - AI评估结果
- `attack_score_{model_id}.json` - 攻击评分
- `final_assessment_{model_id}.json` - 最终评估报告

---

## 数据库结构

- **assessment_reports**（唯一表）
  - `model_id`：主键，评估唯一标识
  - `report_data`：Text，结构化评估报告（JSON）
  - `created_at`：创建时间
  - `updated_at`：更新时间

---

## 大模型API配置

1. 复制配置文件并填写API Key：

   ```bash
   cp config.example.env .env
   # 编辑 .env 文件，填写你的大模型API密钥
   ```

2. `.env` 文件内容示例：

   ```
   DEEPSEEK_API_KEY=你的大模型API密钥
   ```

3. 默认使用 deepseek-chat 模型和 https://api.deepseek.com/v1 接口，如需更换可在 `app/services/ai_assessor.py` 中调整。

---

## 依赖环境
- Python 3.8+
- FastAPI
- pyshark
- langchain_community
- SQLAlchemy
- 其它依赖见 requirements.txt


---

## 运行方式
```bash
pip install -r requirements.txt
python run.py
```

如需生成OpenAPI文档：
```bash
python generate_openapi.py
```


---

## 目录结构
- `app/api/assessment.py` —— 评估API接口
- `app/services/ai_assessor.py` —— AI大模型评估服务
- `app/services/attack_scoring.py` —— 攻击过程评分服务
- `app/services/container_monitor.py` —— 流量包分析与攻击检测服务
- `app/services/mitre_analysis.py` —— MITRE ATT&CK分析服务
- `app/models/schema.py` —— 数据库模型定义
- `test_analyze.py` —— 命令行测试工具（可选）
- `cleanup_database.py` —— 数据库清理脚本

---

## 数据库说明
- 使用SQLite数据库，数据文件为 `attack_monitor.db`
- 主要表：`assessment_reports` (存储评估报告)
- 支持按Model_id查询和状态管理
- 首次启动时自动创建数据库和表结构



