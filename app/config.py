import os

class Settings:
    # SQLite配置
    DB_NAME = os.getenv("DB_NAME", "attack_monitor")
    
    # 服务配置
    HOST = os.getenv("HOST", "0.0.0.0")
    PORT = int(os.getenv("PORT", "15555"))
    RELOAD = os.getenv("RELOAD", "true").lower() == "true"

    @property
    def DATABASE_URL(self):
        """SQLite数据库连接URL"""
        return f"sqlite:///./{self.DB_NAME}.db"

settings = Settings()