import sqlalchemy
from google.cloud.sql.connector import Connector
from configparser import ConfigParser


config = ConfigParser()
config.read("config/db_config.ini")

INSTANCE = config.get("cloudsql", "INSTANCE")
DB_USER = config.get("cloudsql", "DB_USER")
DB_PASS = config.get("cloudsql", "DB_PASS")
DB_NAME = config.get("cloudsql", "DB_NAME")
ENABLE_IAM_AUTH = config.getboolean("cloudsql", "ENABLE_IAM_AUTH", fallback=True)


connector = Connector()


def get_conn():
    return connector.connect(
        INSTANCE,
        "pg8000",
        user=DB_USER,
        password=DB_PASS,
        db=DB_NAME,
        enable_iam_auth=ENABLE_IAM_AUTH,
    )


# === SQLAlchemy engine ===
engine = sqlalchemy.create_engine(
    "postgresql+pg8000://",
    creator=get_conn,
    pool_pre_ping=True,
)


with engine.connect() as conn:
    now = conn.execute(sqlalchemy.text("SELECT now()")).scalar()
    print("Connected successfully. Current time in Cloud SQL:", now)
