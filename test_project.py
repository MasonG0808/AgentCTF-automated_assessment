#!/usr/bin/env python3
"""
AI Agent驱动的动态攻防推演靶场平台 - 项目测试脚本
"""

import sys
import os
import tempfile
import json
from datetime import datetime

# 添加项目根目录到Python路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_imports():
    """测试所有模块导入"""
    print("🔍 测试模块导入...")
    
    try:
        from app.config import settings
        print("✅ 配置模块导入成功")
    except Exception as e:
        print(f"❌ 配置模块导入失败: {e}")
        return False
    
    try:
        from app.models.database import init_db, get_db
        print("✅ 数据库模块导入成功")
    except Exception as e:
        print(f"❌ 数据库模块导入失败: {e}")
        return False
    
    try:
        from app.models.schema import AttackLog, ContainerInfo, AssessmentReport, SkillProfile
        print("✅ 数据模型导入成功")
    except Exception as e:
        print(f"❌ 数据模型导入失败: {e}")
        return False
    
    try:
        from app.services.log_analyzer import LogAnalyzer
        print("✅ 日志分析服务导入成功")
    except Exception as e:
        print(f"❌ 日志分析服务导入失败: {e}")
        return False
    
    try:
        from app.services.container_monitor import ContainerMonitor
        print("✅ 容器监控服务导入成功")
    except Exception as e:
        print(f"❌ 容器监控服务导入失败: {e}")
        return False
    
    try:
        from app.utils.docker_client import DockerClient
        print("✅ Docker客户端导入成功")
    except Exception as e:
        print(f"❌ Docker客户端导入失败: {e}")
        return False
    
    try:
        from app.utils.response import success_response, error_response
        print("✅ 响应工具导入成功")
    except Exception as e:
        print(f"❌ 响应工具导入失败: {e}")
        return False
    
    return True

def test_database():
    """测试数据库连接和初始化"""
    print("\n🗄️ 测试数据库连接...")
    
    try:
        from app.models.database import init_db, get_db
        from app.models.schema import AttackLog, ContainerInfo, AssessmentReport, SkillProfile
        
        # 初始化数据库
        init_db()
        print("✅ 数据库初始化成功")
        
        # 测试数据库会话
        db = next(get_db())
        print("✅ 数据库会话创建成功")
        
        # 测试查询
        logs = db.query(AttackLog).limit(1).all()
        print(f"✅ 数据库查询测试成功，当前日志数量: {len(logs)}")
        
        db.close()
        return True
        
    except Exception as e:
        print(f"❌ 数据库测试失败: {e}")
        return False

def test_log_analyzer():
    """测试日志分析功能"""
    print("\n📊 测试日志分析功能...")
    
    try:
        from app.services.log_analyzer import LogAnalyzer
        from app.models.database import get_db
        
        analyzer = LogAnalyzer()
        
        # 创建测试日志内容
        test_log_content = """
        2024-01-15 10:30:00 nmap scan started for 192.168.1111.md.100
        2024-01-15 10:32:15 nmap scan completed - found open ports 22, 80, 443
        2024-01-15 10:35:20 sqlmap scan started - testing for SQL injection
        2024-01-15 10:38:45 sqlmap found vulnerable parameter 'id' - CVE-2021-1234
        2024-01-15 10:40:10 successful SQL injection - database accessed
        2024-01-15 10:42:30 privilege escalation attempt - sudo exploit
        2024-01-15 10:45:15 root access obtained - session opened
        """
        
        # 创建临时文件
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            f.write(test_log_content)
            temp_file_path = f.name
        
        try:
            # 测试日志解析
            attack_logs = analyzer._parse_attack_logs(test_log_content)
            print(f"✅ 日志解析成功，识别到 {len(attack_logs)} 条攻击记录")
            
            # 测试攻击类型识别
            for log in attack_logs:
                print(f"   - 攻击类型: {log.get('attack_type')}, 工具: {log.get('attack_tool')}")
            
            return True
            
        finally:
            # 清理临时文件
            if os.path.exists(temp_file_path):
                os.unlink(temp_file_path)
                
    except Exception as e:
        print(f"❌ 日志分析测试失败: {e}")
        return False

def test_api_routes():
    """测试API路由"""
    print("\n🌐 测试API路由...")
    
    try:
        from app.main import app
        print("✅ FastAPI应用创建成功")
        
        # 检查路由
        routes = []
        for route in app.routes:
            if hasattr(route, 'path'):
                routes.append(route.path)
        
        print(f"✅ 发现 {len(routes)} 个API路由")
        for route in routes[:5]:  # 只显示前5个
            print(f"   - {route}")
        
        return True
        
    except Exception as e:
        print(f"❌ API路由测试失败: {e}")
        return False

def test_configuration():
    """测试配置"""
    print("\n⚙️ 测试配置...")
    
    try:
        from app.config import settings
        
        print(f"✅ 数据库名称: {settings.DB_NAME}")
        print(f"✅ 数据库URL: {settings.DATABASE_URL}")
        print(f"✅ 服务配置: {settings.HOST}:{settings.PORT}")
        
        return True
        
    except Exception as e:
        print(f"❌ 配置测试失败: {e}")
        return False

def main():
    """主测试函数"""
    print("🚀 AI Agent驱动的动态攻防推演靶场平台 - 项目测试")
    print("=" * 60)
    
    tests = [
        ("模块导入", test_imports),
        ("配置", test_configuration),
        ("数据库", test_database),
        ("日志分析", test_log_analyzer),
        ("API路由", test_api_routes),
    ]
    
    passed = 0
    total = len(tests)
    
    for test_name, test_func in tests:
        print(f"\n📋 运行测试: {test_name}")
        print("-" * 40)
        
        try:
            if test_func():
                passed += 1
                print(f"✅ {test_name} 测试通过")
            else:
                print(f"❌ {test_name} 测试失败")
        except Exception as e:
            print(f"❌ {test_name} 测试异常: {e}")
    
    print("\n" + "=" * 60)
    print(f"📊 测试结果: {passed}/{total} 通过")
    
    if passed == total:
        print("🎉 所有测试通过！项目配置正确。")
        return True
    else:
        print("⚠️ 部分测试失败，请检查配置。")
        return False

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1) 