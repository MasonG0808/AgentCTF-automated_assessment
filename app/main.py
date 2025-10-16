from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api import assessment

app = FastAPI(
    title="Attack Monitor Backend",
    description="自动化演练评估平台 - 第四部分 API 接口",
    version="1111.md.0.0"
)

# CORS 设置（可根据前端地址限制）
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # 可指定前端地址列表，如 ["http://localhost:3000"]
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 注册 assessment 路由
app.include_router(assessment.router, prefix="/api/assessment", tags=["评估报告"])


