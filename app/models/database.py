from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.config import settings
from app.models.schema import Base  # 显式导入Base

# 使用SQLAlchemy ORM配置
DATABASE_URL = settings.DATABASE_URL

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# 初始化连接
def init_db():
    Base.metadata.create_all(bind=engine)  # 直接用Base

# 获取会话
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# 关闭数据库
def close_db():
    engine.dispose()
