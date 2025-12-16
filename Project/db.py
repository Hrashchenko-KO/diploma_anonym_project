from decimal import Decimal
import sqlalchemy
from sqlalchemy import text
from google.cloud.sql.connector import Connector
from configparser import ConfigParser
from typing import Dict, Optional, List
import uuid
from datetime import date
from werkzeug.security import (
    generate_password_hash,
)
from google.cloud import kms
from google.oauth2 import service_account
import os


# === Читаємо конфігурацію ===
config = ConfigParser()
config.read("config/db_config.ini")

INSTANCE = config.get("cloudsql", "INSTANCE")
DB_USER = config.get("cloudsql", "DB_USER")
DB_PASS = config.get("cloudsql", "DB_PASS")
DB_NAME = config.get("cloudsql", "DB_NAME")
ENABLE_IAM_AUTH = config.getboolean("cloudsql", "ENABLE_IAM_AUTH", fallback=True)
KMS_PROJECT_ID = config.get("kms", "PROJECT_ID")
KMS_LOCATION = config.get("kms", "LOCATION")
KMS_KEY_RING = config.get("kms", "KEY_RING")
KMS_KEY_ID = config.get("kms", "KEY_ID")
KMS_CREDENTIALS_PATH = config.get("kms", "CREDENTIALS")


_kms_client: kms.KeyManagementServiceClient | None = None
_KMS_KEY_NAME: str | None = None

# === Конектор Cloud SQL ===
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


# === SQLAlchemy Engine ===
engine = sqlalchemy.create_engine(
    "postgresql+pg8000://",
    creator=get_conn,
    pool_pre_ping=True,
)


def _get_kms_client():
    global _kms_client, _KMS_KEY_NAME
    if _kms_client is None:
        if KMS_CREDENTIALS_PATH and os.path.exists(KMS_CREDENTIALS_PATH):
            creds = service_account.Credentials.from_service_account_file(
                KMS_CREDENTIALS_PATH
            )
            _kms_client = kms.KeyManagementServiceClient(credentials=creds)
        else:
            # Фолбек: ADC (Cloud Run / VM / gcloud auth)
            _kms_client = kms.KeyManagementServiceClient()

        _KMS_KEY_NAME = _kms_client.crypto_key_path(
            KMS_PROJECT_ID, KMS_LOCATION, KMS_KEY_RING, KMS_KEY_ID
        )
    return _kms_client, _KMS_KEY_NAME


def kms_encrypt_value(value: Optional[float | Decimal | str]) -> Optional[bytes]:
    """
    Шифруємо число/рядок через KMS. None -> None.
    """
    if value is None:
        return None

    client, key_name = _get_kms_client()
    plaintext = str(value).encode("utf-8")
    resp = client.encrypt(request={"name": key_name, "plaintext": plaintext})
    return resp.ciphertext


def kms_decrypt_value(raw: Optional[object]) -> Optional[str]:
    """
    Дешифруємо значення із БД.
    - Якщо вже звичайне число/рядок (старі дані) – просто наводимо до рядка.
    - Якщо bytes/bytea – розшифровуємо через KMS.
    """
    if raw is None:
        return None

    if isinstance(raw, (int, float, Decimal, str)):
        return str(raw)

    # bytea / memoryview з pg8000
    if isinstance(raw, (bytes, bytearray, memoryview)):
        cipher = bytes(raw)
        client, key_name = _get_kms_client()
        resp = client.decrypt(request={"name": key_name, "ciphertext": cipher})
        return resp.plaintext.decode("utf-8")

    return str(raw)


def normalize_bool(value):
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().lower() in ("t", "true", "1", "yes", "y")


def fetch_employees(page=1, page_size=25, q=None, sort_by="full_name", sort_dir="asc"):
    offset = (page - 1) * page_size
    params = {"limit": page_size, "offset": offset}
    where_clause = ""

    if q:
        where_clause = "WHERE full_name ILIKE :q"
        params["q"] = f"%{q}%"

    allowed_sort = {
        "full_name": "full_name",
        "status": "is_active",
        "title": "title",
        "title_level": "title_level",
        "country": "country",
        "city": "city",
        "end_date": "end_date",
        "gdpr_requested": "gdpr_requested",
        "gdpr_processed": "gdpr_processed",
    }

    sort_col = allowed_sort.get(sort_by, "full_name")
    sort_dir_sql = "DESC" if str(sort_dir).lower() == "desc" else "ASC"

    order_clause = f"ORDER BY {sort_col} {sort_dir_sql}, full_name ASC"

    sql = f"""
        SELECT
            employee_id,
            full_name,
            title,
            title_level,
            country,
            city,
            end_date,
            gdpr_requested,
            gdpr_processed,
            is_active
        FROM prj.v_employees_extended
        {where_clause}
        {order_clause}
        LIMIT :limit OFFSET :offset
    """

    count_sql = f"SELECT COUNT(*) FROM prj.v_employees_extended {where_clause}"

    with engine.connect() as conn:
        rows = conn.execute(text(sql), params).mappings().all()
        total = conn.execute(text(count_sql), params).scalar() or 0

    users = []
    for r in rows:
        users.append(
            {
                "employee_id": r["employee_id"],
                "full_name": r["full_name"],
                "title": r["title"],
                "title_level": r["title_level"],
                "country": r["country"],
                "city": r["city"],
                "end_date": r["end_date"],
                "gdpr_requested": (
                    "Yes" if normalize_bool(r["gdpr_requested"]) else "No"
                ),
                "gdpr_processed": (
                    "Yes" if normalize_bool(r["gdpr_processed"]) else "No"
                ),
                "is_active": normalize_bool(r["is_active"]),
            }
        )

    return users, total


def fetch_employee(employee_id: str):
    sql = """
        SELECT
            employee_id,
            first_name,
            last_name,
            email,
            phone,
            title,
            title_level,
            gender,
            birthday_date,
            country,
            city,
            postal_code,
            tax_id,
            is_active
        FROM prj.v_employees_extended
        WHERE employee_id = :id
        LIMIT 1
    """

    with engine.connect() as conn:
        row = conn.execute(text(sql), {"id": employee_id}).mappings().first()

    if not row:
        return None

    return {
        "employee_id": row["employee_id"],
        "first_name": row["first_name"],
        "last_name": row["last_name"],
        "email": row["email"],
        "phone": row["phone"],
        "title": row["title"],
        "title_level": row["title_level"],
        "gender": row["gender"],
        "birthday_date": row["birthday_date"],
        "country": row["country"],
        "city": row["city"],
        "postal_code": row["postal_code"],
        "tax_id": row["tax_id"],
        "is_active": normalize_bool(row["is_active"]),
    }


ALLOWED_EMP_FIELDS = {
    "first_name",
    "last_name",
    "email",
    "phone",
    "birthday_date",
    "country",
    "city",
    "postal_code",
    "tax_id",
    "title_id",
    "title_level_id",
    "gender_id",
}


def update_employee(employee_id: str, data: Dict) -> int:
    payload = {k: v for k, v in data.items() if k in ALLOWED_EMP_FIELDS}
    if not payload:
        return 0

    for key in ("title_id", "title_level_id", "gender_id"):
        if key in payload:
            v = payload[key]
            if v in (None, "", "null"):
                payload[key] = None
            else:
                try:
                    payload[key] = int(v)
                except Exception:
                    payload[key] = None

    set_parts = [f"{k} = :{k}" for k in payload.keys()]

    sql = f"""
        UPDATE prj.employees
        SET {', '.join(set_parts)}
        WHERE employee_id = :employee_id
    """

    payload["employee_id"] = employee_id

    with engine.begin() as conn:
        res = conn.execute(text(sql), payload)
        return res.rowcount or 0


def get_compensation(employee_id: str):
    sql = """
        SELECT base_salary, bonus_amount, base_salary_old, bonus_amount_old
        FROM prj.salaries
        WHERE employee_id = :id
        LIMIT 1
    """
    with engine.connect() as conn:
        row = conn.execute(text(sql), {"id": employee_id}).first()

    if not row:
        return {"base_salary": None, "bonus_amount": None}

    enc_base, enc_bonus, base_old, bonus_old = row

    def to_float(raw_enc, raw_old):
        src = raw_enc if raw_enc is not None else raw_old
        s = kms_decrypt_value(src)
        if s is None or str(s).strip() == "":
            return None
        try:
            return float(s)
        except Exception:
            return None

    return {
        "base_salary": to_float(enc_base, base_old),
        "bonus_amount": to_float(enc_bonus, bonus_old),
    }


def upsert_compensation(employee_id: str, base_salary, bonus_amount) -> int:

    enc_base = kms_encrypt_value(base_salary) if base_salary is not None else None
    enc_bonus = kms_encrypt_value(bonus_amount) if bonus_amount is not None else None

    sql = """
        INSERT INTO prj.salaries (
            employee_id,
            base_salary_old,
            bonus_amount_old,
            base_salary,
            bonus_amount
        )
        VALUES (
            :id,
            :base_salary_old,
            :bonus_amount_old,
            :base_salary,
            :bonus_amount
        )
        ON CONFLICT (employee_id) DO UPDATE
        SET base_salary_old  = EXCLUDED.base_salary_old,
            bonus_amount_old = EXCLUDED.bonus_amount_old,
            base_salary      = EXCLUDED.base_salary,
            bonus_amount     = EXCLUDED.bonus_amount
    """
    with engine.begin() as conn:
        conn.execute(
            text(sql),
            {
                "id": employee_id,
                "base_salary_old": base_salary,
                "bonus_amount_old": bonus_amount,
                "base_salary": enc_base,
                "bonus_amount": enc_bonus,
            },
        )
    return 1


def get_termination_reasons() -> List[Dict]:

    sql = """
        SELECT id, code, description
        FROM prj.dim_termination_reason
        WHERE is_active = TRUE
        ORDER BY id
    """
    with engine.connect() as conn:
        rows = conn.execute(text(sql)).mappings().all()

    return [
        {
            "id": row["id"],
            "code": row["code"],
            "description": row["description"],
        }
        for row in rows
    ]


def _has_column(conn, schema: str, table: str, column: str) -> bool:
    chk_sql = """
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = :schema
          AND table_name   = :table
          AND column_name  = :col
        LIMIT 1
    """
    return bool(
        conn.execute(
            text(chk_sql), {"schema": schema, "table": table, "col": column}
        ).scalar()
    )


def create_termination(
    employee_id: str,
    term_date,
    reason_id: int,
    gdpr_requested: bool,
) -> str:

    termination_id = str(uuid.uuid4())

    sql_insert = """
        INSERT INTO prj.terminations (
            termination_id,
            employee_id,
            term_date,
            reason_id,
            gdpr_requested,
            gdpr_requested_time,
            gdpr_processed,
            gdpr_processed_time
        )
        VALUES (
            :termination_id,
            :employee_id,
            :term_date,
            :reason_id,
            :gdpr_requested,
            CASE WHEN :gdpr_requested THEN NOW() ELSE NULL END,
            FALSE,
            NULL
        )
    """

    sql_update_is_active = """
        UPDATE prj.employees
        SET is_active = FALSE
        WHERE employee_id = :employee_id
    """

    sql_update_end_date = """
        UPDATE prj.employees
        SET end_date = :term_date
        WHERE employee_id = :employee_id
    """

    with engine.begin() as conn:
        conn.execute(
            text(sql_insert),
            {
                "termination_id": termination_id,
                "employee_id": employee_id,
                "term_date": term_date,
                "reason_id": reason_id,
                "gdpr_requested": bool(gdpr_requested),
            },
        )

        conn.execute(
            text(sql_update_is_active),
            {"employee_id": employee_id},
        )

        if _has_column(conn, "prj", "employees", "end_date"):
            conn.execute(
                text(sql_update_end_date),
                {"employee_id": employee_id, "term_date": term_date},
            )

    return termination_id


def _next_employee_id(conn) -> str:

    sql_numeric = "SELECT (MAX(employee_id::bigint) + 1)::text FROM prj.employees WHERE employee_id ~ '^[0-9]+$'"
    next_numeric = conn.execute(text(sql_numeric)).scalar()

    if next_numeric:
        return next_numeric

    sql_prefixed = """
        SELECT 'E' ||
               lpad((COALESCE(MAX(regexp_replace(employee_id, '\\D', '', 'g')::bigint),0) + 1)::text, 6, '0')
        FROM prj.employees
    """
    return conn.execute(text(sql_prefixed)).scalar()


ALLOWED_EMP_CREATE_FIELDS = {
    "first_name",
    "last_name",
    "email",
    "phone",
    "title",
    "title_level",
    "gender",
    "birthday_date",
    "country",
    "city",
    "postal_code",
    "tax_id",
    "is_active",
}


def create_employee(
    *,
    first_name: str,
    last_name: str,
    email: str,
    phone: Optional[str],
    birthday_date: Optional[str],
    country: str,
    city: Optional[str],
    postal_code: Optional[str],
    tax_id: Optional[str],
    is_active: bool,
    title_id: int,
    title_level_id: int,
    gender_id: int,
    base_salary: Optional[Decimal] = None,
    bonus_amount: Optional[Decimal] = None,
) -> str:

    with engine.begin() as conn:
        max_sql = (
            "SELECT MAX(employee_id) FROM prj.employees WHERE length(employee_id) < 30"
        )
        max_id = conn.execute(text(max_sql)).scalar()

        if max_id and len(max_id) >= 2 and max_id[0] == "E":
            try:
                num = int(max_id[1:])
            except ValueError:
                num = 0
        else:
            num = 0

        new_num = num + 1
        employee_id = f"E{new_num:06d}"

        country_name_to_store = country

        insert_emp_sql = """
            INSERT INTO prj.employees (
                employee_id,
                first_name,
                last_name,
                email,
                phone,
                birthday_date,
                country,
                city,
                postal_code,
                tax_id,
                is_active,
                title_id,
                title_level_id,
                gender_id
            )
            VALUES (
                :employee_id,
                :first_name,
                :last_name,
                :email,
                :phone,
                :birthday_date,
                :country,
                :city,
                :postal_code,
                :tax_id,
                :is_active,
                :title_id,
                :title_level_id,
                :gender_id
            )
        """

        conn.execute(
            text(insert_emp_sql),
            {
                "employee_id": employee_id,
                "first_name": first_name,
                "last_name": last_name,
                "email": email,
                "phone": phone,
                "birthday_date": birthday_date,
                "country": country_name_to_store,
                "city": city,
                "postal_code": postal_code,
                "tax_id": tax_id,
                "is_active": is_active,
                "title_id": title_id,
                "title_level_id": title_level_id,
                "gender_id": gender_id,
            },
        )

        if base_salary is not None or bonus_amount is not None:
            enc_base = (
                kms_encrypt_value(base_salary) if base_salary is not None else None
            )
            enc_bonus = (
                kms_encrypt_value(bonus_amount) if bonus_amount is not None else None
            )

            conn.execute(
                text(
                    """
                    INSERT INTO prj.salaries (
                        employee_id,
                        base_salary_old,
                        bonus_amount_old,
                        base_salary,
                        bonus_amount
                    )
                    VALUES (
                        :id,
                        :base_salary_old,
                        :bonus_amount_old,
                        :base_salary,
                        :bonus_amount
                    )
                    ON CONFLICT (employee_id) DO UPDATE
                    SET base_salary_old  = EXCLUDED.base_salary_old,
                        bonus_amount_old = EXCLUDED.bonus_amount_old,
                        base_salary      = EXCLUDED.base_salary,
                        bonus_amount     = EXCLUDED.bonus_amount
                """
                ),
                {
                    "id": employee_id,
                    "base_salary_old": base_salary,
                    "bonus_amount_old": bonus_amount,
                    "base_salary": enc_base,
                    "bonus_amount": enc_bonus,
                },
            )

    return employee_id


def fetch_countries() -> list[str]:

    sql = "SELECT name_en FROM prj.v_country_retention_defaults ORDER BY name_en"
    with engine.connect() as conn:
        return [r[0] for r in conn.execute(text(sql)).all()]


def get_countries() -> List[Dict]:
    sql = """
        SELECT country_uri, name_en
        FROM prj.v_country_retention_defaults
        ORDER BY name_en
    """
    with engine.connect() as conn:
        return [
            {"id": row["country_uri"], "name": row["name_en"]}
            for row in conn.execute(text(sql)).mappings()
        ]


def get_genders() -> List[Dict]:
    sql = """
        SELECT id, name
        FROM prj.dim_gender
        WHERE is_active = TRUE
        ORDER BY name
    """
    with engine.connect() as conn:
        return [
            {"id": row["id"], "name": row["name"]}
            for row in conn.execute(text(sql)).mappings()
        ]


def get_titles() -> List[Dict]:
    sql = """
        SELECT id, name
        FROM prj.dim_title
        WHERE is_active = TRUE
        ORDER BY name
    """
    with engine.connect() as conn:
        return [
            {"id": row["id"], "name": row["name"]}
            for row in conn.execute(text(sql)).mappings()
        ]


def get_title_levels() -> List[Dict]:
    sql = """
        SELECT id, name
        FROM prj.dim_title_level
        WHERE is_active = TRUE
        ORDER BY sort_order, name
    """
    with engine.connect() as conn:
        return [
            {"id": row["id"], "name": row["name"]}
            for row in conn.execute(text(sql)).mappings()
        ]


def get_app_user_by_email(email: str):

    sql = """
        SELECT
            u.user_id,
            u.employee_id,
            u.email,
            u.password_hash,
            COALESCE(e.first_name || ' ' || e.last_name, NULL) AS full_name
        FROM prj.app_users u
        LEFT JOIN prj.v_employees_extended e
               ON e.employee_id = u.employee_id
        WHERE LOWER(u.email) = LOWER(:email)
          AND u.is_active = TRUE
        LIMIT 1
    """
    with engine.connect() as conn:
        row = conn.execute(text(sql), {"email": email}).mappings().first()

    return dict(row) if row else None


def create_app_user(employee_id: str | None, email: str, plain_password: str) -> int:

    pwd_hash = generate_password_hash(plain_password)

    sql = """
        INSERT INTO prj.app_users (employee_id, email, password_hash, is_active)
        VALUES (:employee_id, :email, :password_hash, TRUE)
        RETURNING user_id
    """
    with engine.begin() as conn:
        user_id = conn.execute(
            text(sql),
            {
                "employee_id": employee_id,
                "email": email,
                "password_hash": pwd_hash,
            },
        ).scalar()
    return user_id


def get_dashboard_stats():

    with engine.connect() as conn:
        agg_sql = """
            SELECT
                COUNT(*)                                           AS total_employees,
                COUNT(*) FILTER (WHERE is_active)                  AS active_employees,
                COUNT(*) FILTER (WHERE NOT is_active)              AS inactive_employees,
                COUNT(*) FILTER (WHERE gdpr_requested)             AS gdpr_requested,
                COUNT(*) FILTER (WHERE gdpr_requested
                                  AND NOT gdpr_processed)          AS gdpr_pending,
                COUNT(*) FILTER (WHERE gdpr_processed)             AS gdpr_processed
            FROM prj.v_employees_extended;
        """
        agg_row = conn.execute(text(agg_sql)).mappings().first() or {}

        country_sql = """
            SELECT
                COALESCE(NULLIF(country, ''), 'Unknown') AS country,
                COUNT(*) AS cnt
            FROM prj.v_employees_extended
            GROUP BY COALESCE(NULLIF(country, ''), 'Unknown')
            ORDER BY cnt DESC
            LIMIT 5;
        """
        countries = [
            {"label": r["country"], "value": r["cnt"]}
            for r in conn.execute(text(country_sql)).mappings().all()
        ]

        title_level_sql = """
            SELECT
                COALESCE(NULLIF(title_level, ''), 'Unknown') AS lvl,
                COUNT(*) AS cnt
            FROM prj.v_employees_extended
            GROUP BY COALESCE(NULLIF(title_level, ''), 'Unknown')
            ORDER BY cnt DESC;
        """
        title_levels = [
            {"label": r["lvl"], "value": r["cnt"]}
            for r in conn.execute(text(title_level_sql)).mappings().all()
        ]

        term_sql = """
            SELECT
                to_char(date_trunc('month', term_date), 'YYYY-MM') AS ym,
                COUNT(*) AS cnt
            FROM prj.terminations
            WHERE term_date >= (current_date - interval '11 months')
            GROUP BY ym
            ORDER BY ym;
        """
        terminations = [
            {"label": r["ym"], "value": r["cnt"]}
            for r in conn.execute(text(term_sql)).mappings().all()
        ]

    return {
        "total_employees": int(agg_row.get("total_employees", 0)),
        "active_employees": int(agg_row.get("active_employees", 0)),
        "inactive_employees": int(agg_row.get("inactive_employees", 0)),
        "gdpr_requested": int(agg_row.get("gdpr_requested", 0)),
        "gdpr_pending": int(agg_row.get("gdpr_pending", 0)),
        "gdpr_processed": int(agg_row.get("gdpr_processed", 0)),
        "by_country": countries,
        "by_title_level": title_levels,
        "terminations_by_month": terminations,
    }


if __name__ == "__main__":
    with engine.connect() as conn:
        now = conn.execute(text("SELECT now()")).scalar()
        print("✅ Connected to Cloud SQL. Current time:", now)
