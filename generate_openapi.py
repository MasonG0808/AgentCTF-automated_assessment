#!/usr/bin/env python3
"""
生成OpenAPI规范文档
"""

from fastapi.openapi.utils import get_openapi
from json import dumps
from app.main import app

def generate_openapi_json():
    """生成OpenAPI规范文档"""
    openapi_schema = get_openapi(
        title="AI Agent驱动的动态攻防推演靶场平台 API",
        version="1111.md.0.0",
        description="自动化演练评估平台 - 第四部分 API 接口",
        routes=app.routes,
    )
    
    with open("openapi.json", "w", encoding="utf-8") as f:
        f.write(dumps(openapi_schema, ensure_ascii=False, indent=2))
    
    print("✅ OpenAPI规范文档已生成: openapi.json")

if __name__ == "__main__": 
    generate_openapi_json() 