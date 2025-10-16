#!/usr/bin/env python3
"""
AI Agent驱动的动态攻防推演靶场平台 - 启动脚本
"""

import uvicorn
from dotenv import load_dotenv
from app.config import settings

# 加载环境变量
load_dotenv()

if __name__ == "__main__":
    print("🚀 启动AI Agent驱动的动态攻防推演靶场平台...")
    print(f"📍 服务地址: http://{settings.HOST}:{settings.PORT}")
    print(f"📚 API文档: http://{settings.HOST}:{settings.PORT}/docs")
    print(f"🗄️ 数据库: SQLite ({settings.DB_NAME}.db)")
    print(f"🔄 自动重载: {settings.RELOAD}")
    print("=" * 50)
    
    # 启动服务器
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.RELOAD,
        log_level="info"
    ) 