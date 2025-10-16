#Automated-assessment部署文档

## 环境要求
- Python 3.8+
- Wireshark/tshark
- SQLite 3 (Python内置)

## 快速部署

### 1. 安装依赖

#### 方法一：使用 pip（传统方式）
```bash
# 创建虚拟环境
python3 -m venv .venv
source .venv/bin/activate  # Linux/Mac
.venv\Scripts\activate     # Windows

# 安装项目依赖
pip install -r requirements.txt
```

#### 方法二：使用 uv（推荐，更快）
```bash
# 安装 uv（如果尚未安装）
# Windows
pip install uv
 
# Linux/macOS
curl -LsSf https://astral.sh/uv/install.sh | sh

# 使用uv 
uv sync
```


### 2. 配置环境
```bash
# 复制配置文件
cp config.example.env .env
```
编辑 `.env` 文件：
```bash
# API密钥（必填）
DEEPSEEK_API_KEY=your_deepseek_api_key_here
# 默认端口：15555
```

### 3. 启动服务
```bash
# 开发模式启动
python run.py

# 或生产模式启动
pip install gunicorn
gunicorn --bind 0.0.0.0:16666 app.main:app
```

### 4. 验证服务
- 访问 http://localhost:15555/docs 查看API文档
- 测试接口：curl http://localhost:15555/api/assessment/status/health

## 常见问题

### 端口被占用
修改 `.env` 文件中的 `PORT` 配置

### Wireshark/tshark 安装
```bash
# Ubuntu/Debian
sudo apt install wireshark tshark

# CentOS/RHEL
sudo yum install wireshark wireshark-cli

# Windows
# 从 https://www.wireshark.org/download.html 下载安装
```

### 数据库问题
首次启动会自动创建SQLite数据库，无需手动配置
