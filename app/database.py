from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, Index
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime, timezone

DATABASE_URL = "mysql+pymysql://secure_user:secure_pass@localhost:3307/secure_db"

engine = create_engine(DATABASE_URL, echo=False)
SessionLocal = sessionmaker(bind=engine)

Base = declarative_base()


class SecurityLog(Base):
    __tablename__ = "security_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String(255), default=lambda: datetime.now(timezone.utc).isoformat())
    client_subject = Column(String(255))
    role = Column(String(255))
    nonce = Column(String(255))
    status = Column(String(50))
    reason = Column(Text)


class UsedNonce(Base):
    __tablename__ = "used_nonces"

    id = Column(Integer, primary_key=True, index=True)
    nonce = Column(String(255), nullable=False, unique=True)
    subject = Column(String(255))
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime, nullable=False)


Index("idx_used_nonces_expires_at", UsedNonce.expires_at)


def init_db():
    Base.metadata.create_all(bind=engine)
