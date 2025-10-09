
from sqlalchemy import create_engine, Integer, String, LargeBinary, ForeignKey, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

engine = create_engine("sqlite:///server/cloud.db", echo=False, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    # TOTP secret base32
    totp_secret: Mapped[str] = mapped_column(String(64))
    # Optional: phone
    phone: Mapped[str | None] = mapped_column(String(32), nullable=True)

    files: Mapped[list["StoredFile"]] = relationship(back_populates="owner")

class StoredFile(Base):
    __tablename__ = "stored_files"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    name: Mapped[str] = mapped_column(String(200)) # remote name
    path: Mapped[str] = mapped_column(String(400)) # path on disk

    owner: Mapped[User] = relationship(back_populates="files")
    __table_args__ = (UniqueConstraint("owner_id", "name", name="uix_owner_name"),)

def init_db():
    Base.metadata.create_all(bind=engine)
