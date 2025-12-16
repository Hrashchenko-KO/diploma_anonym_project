import argparse
import hashlib
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import pandas as pd
import sqlalchemy
from sqlalchemy import text, bindparam
from sqlalchemy.engine import Engine

from configparser import ConfigParser
from google.cloud.sql.connector import Connector
import yaml
from datetime import date
import time  # ⬅️ ДЛЯ вимірювання тривалості запуску


# ============================================================
# 1. Підключення до Cloud SQL (PostgreSQL) через config.ini
# ============================================================


def create_engine_from_ini(ini_path: str = "config/db_config.ini") -> Engine:
    config = ConfigParser()
    read_files = config.read(ini_path)
    if not read_files:
        raise RuntimeError(f"Cannot read DB config from {ini_path}")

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

    engine = sqlalchemy.create_engine(
        "postgresql+pg8000://",
        creator=get_conn,
        pool_pre_ping=True,
    )
    return engine


# ============================================================
# 2. Стратегії анонімізації (pandas.Series -> Series)
# ============================================================


class AnonymizationStrategy:
    def apply(self, s: pd.Series) -> pd.Series:
        raise NotImplementedError


class MaskEmailStrategy(AnonymizationStrategy):
    """
    Повна анонімізація e-mail через prefix + UUID:
      ivan.petrov@example.com -> EMAIL_550e8400-e29b-41d4-a716-446655440000@masked.local

    Переваги:
      • Повна незворотність (irreversible anonymisation)
      • Унікальність за рахунок UUID4
      • Відсутність залежності від вхідного значення
      • Уніфікований домен (не зберігає PII)
    """

    def __init__(self, prefix: str = "EMAIL_", domain: str = "masked.local"):
        self.prefix = prefix
        self.domain = domain

    def apply(self, s: pd.Series) -> pd.Series:
        def mask_one(v: Any) -> Optional[str]:
            if pd.isna(v):
                return None
            uid = uuid.uuid4()
            return f"{self.prefix}{uid}@{self.domain}"

        return s.apply(mask_one).astype("string")


class StableHashStrategy(AnonymizationStrategy):
    """
    Стабільний або "посилений" хеш з сіллю.

    Підтримує два режими:
      1) Статична сіль (salt): детермінований хеш
         - однакові вхідні значення → однаковий вихідний хеш
         - сіль задається в YAML: params.salt: "some_secret"

      2) Рандомна сіль (use_random_salt = True):
         - для КОЖНОГО значення генерується випадкова сіль
         - однакові вхідні значення → різні хеші
         - максимальна анонімізація, повна втрата можливості порівняння

    Важливо:
      - якщо use_random_salt = True, параметр salt ігнорується
      - якщо use_random_salt = False і salt не задано → хеш тільки від значення (як раніше)
    """

    def __init__(self, salt: str = "", use_random_salt: bool = False):
        self.use_random_salt = bool(use_random_salt)
        self.salt = salt or ""

    def apply(self, s: pd.Series) -> pd.Series:
        def h(v: Any) -> Optional[str]:
            if pd.isna(v):
                return None

            v_str = str(v)

            if self.use_random_salt:
                # Генеруємо випадкову сіль для КОЖНОГО значення
                # 16 байт → 32 hex-символи
                random_salt = secrets.token_hex(16)
                data = (random_salt + v_str).encode("utf-8")
            else:
                # Статична (або порожня) сіль — детермінований режим
                data = (self.salt + v_str).encode("utf-8")

            return hashlib.sha256(data).hexdigest()

        return s.apply(h).astype("string")


class PseudonymTokenStrategy(AnonymizationStrategy):
    """
    Токенізація на основі UUID4:
      +380501234567 -> TOKEN_550e8400-e29b-41d4-a716-446655440000

    * для кожного не-NULL значення генерується новий UUID4
    * префікс задається через параметр prefix (наприклад: 'TOKEN_', 'LN_', 'CITY_')
    * параметри length / salt з YAML ігноруються (залишені для backward-compatibility)
    """

    def __init__(self, prefix: str = "TOKEN_"):
        # length і salt залишаємо в сигнатурі, щоб не ламати існуючий YAML,
        # але в алгоритмі більше не використовуємо
        self.prefix = prefix

    def apply(self, s: pd.Series) -> pd.Series:
        def tok(v: Any) -> Optional[str]:
            if pd.isna(v):
                return None
            # новий випадковий UUID4 для кожного значення
            return f"{self.prefix}{uuid.uuid4()}"

        return s.apply(tok).astype("string")


class AgeBandStrategy(AnonymizationStrategy):
    """
    Узагальнення для дат народження:
    - band_size: ширина вікового діапазону (за замовчуванням 10 років)
    - mid_offset: зсув для центрального віку всередині бенду
    У БД записуємо синтетичну дату (тип DATE), щоб Postgres не лаявся.
    """

    def __init__(self, band_size: int = 10, mid_offset: int | None = None, **kwargs):
        self.band_size = max(1, int(band_size))
        self.mid_offset = mid_offset

    def apply(self, s: pd.Series) -> pd.Series:
        today = date.today()

        def to_bucketed_date(v):
            if pd.isna(v):
                return None

            # Приводимо до date
            if isinstance(v, str):
                try:
                    v_date = pd.to_datetime(v).date()
                except Exception:
                    return None
            elif isinstance(v, pd.Timestamp):
                v_date = v.date()
            elif isinstance(v, date):
                v_date = v
            else:
                return None

            # Рахуємо вік
            age = (
                today.year
                - v_date.year
                - ((today.month, today.day) < (v_date.month, v_date.day))
            )

            # Відсікаємо дивні значення
            if age < 0 or age > 120:
                return None

            # Початок бенду
            band_start = (age // self.band_size) * self.band_size

            # Центральний вік
            if self.mid_offset is not None:
                mid_age = band_start + int(self.mid_offset)
            else:
                mid_age = band_start + self.band_size // 2

            birth_year = today.year - mid_age

            # Синтетична дата
            return date(birth_year, 1, 1)

        return s.apply(to_bucketed_date)


class DateBandStrategy(AnonymizationStrategy):
    """
    Узагальнення довільних дат по фіксованому інтервалу в днях.
    Використовується для term_date, щоб прибрати точну дату звільнення.

    Приклад:
      band_size_days = 30 → всі дати всередині ~місяця
      мапляться на одну "опорну" дату (початок інтервалу).
    """

    def __init__(self, band_size_days: int = 30):
        self.band_size_days = max(1, int(band_size_days))

    def apply(self, s: pd.Series) -> pd.Series:
        def bucket(v):
            if pd.isna(v):
                return None
            try:
                d = pd.to_datetime(v).date()
            except Exception:
                return None

            ordinal = d.toordinal()
            bucket_start = (ordinal // self.band_size_days) * self.band_size_days
            return date.fromordinal(bucket_start)

        return s.apply(bucket)


class NullifyStrategy(AnonymizationStrategy):
    """Повне видалення / занулення."""

    def apply(self, s: pd.Series) -> pd.Series:
        return pd.Series([None] * len(s), index=s.index, dtype="object")


class GeneralizeCountryStrategy(AnonymizationStrategy):
    """Приклад генералізації країни по макрорегіону."""

    def apply(self, s: pd.Series) -> pd.Series:
        def gen(v: Any) -> Optional[str]:
            if pd.isna(v):
                return None
            v_str = str(v).strip().lower()
            if v_str in ("Ukraine", "ua", "украина", "україна"):
                return "Eastern Europe"
            if v_str in ("Germany", "de", "france", "fr", "italy", "it", "spain", "es"):
                return "Western Europe"
            if v_str in ("United States", "usa", "us", "сша"):
                return "North America"
            return "Other"

        return s.apply(gen).astype("string")


class SetValueStrategy(AnonymizationStrategy):
    """Замінити усі значення у колонці на одну фіксовану константу."""

    def __init__(self, value: Any):
        self.value = value

    def apply(self, s: pd.Series) -> pd.Series:
        return pd.Series([self.value] * len(s), index=s.index)


class StrategyFactory:
    @staticmethod
    def from_name(
        name: str, params: Optional[Dict[str, Any]] = None
    ) -> AnonymizationStrategy:
        params = params or {}
        name = (name or "").lower()
        if name == "mask_email":
            return MaskEmailStrategy(**params)
        if name == "hash":
            return StableHashStrategy(**params)
        if name in ("token", "tokenize", "tokenization"):
            return PseudonymTokenStrategy(**params)
        if name in ("age_band", "ageband"):
            return AgeBandStrategy(**params)
        if name in ("date_band", "dateband"):
            return DateBandStrategy(**params)
        if name in ("null", "nullify", "remove"):
            return NullifyStrategy()
        if name in ("generalize_country", "country_generalization"):
            return GeneralizeCountryStrategy()
        if name in ("set_value", "constant", "const"):
            return SetValueStrategy(**params)
        raise ValueError(f"Unknown strategy: {name}")


# ============================================================
# 3. Конфіг: правила для таблиць
# ============================================================


@dataclass
class ColumnRule:
    name: str
    strategy_name: str
    params: Dict[str, Any] = field(default_factory=dict)

    def build_strategy(self) -> AnonymizationStrategy:
        # Захист від порожньої / null стратегії в YAML
        if not self.strategy_name:
            raise ValueError(
                f"Empty or null strategy for column '{self.name}' in YAML config"
            )
        return StrategyFactory.from_name(self.strategy_name, self.params)


@dataclass
class TableRule:
    table: str
    id_column: str
    columns: List[ColumnRule]


@dataclass
class ConfigModel:
    employee_table: str  # фізична таблиця employees
    termination_table: str
    employee_id_column: str
    where_clause: str
    id_strategy: str
    tables: List[TableRule]
    audit_log_table: Optional[str] = None

    # джерело для вибірки (view). Якщо не задане — беремо employee_table
    employee_view: Optional[str] = None


def load_yaml_config(path: str) -> ConfigModel:
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    ts = data.get("target_selection", {})
    emp_tbl = ts.get("employee_table")
    term_tbl = ts.get("termination_table")
    emp_id_col = ts.get("employee_id_column", "employee_id")
    where_clause = ts.get(
        "where_clause", "e.is_active = FALSE AND t.gdpr_requested = TRUE"
    )
    emp_view = ts.get("employee_view")  # може бути None

    id_pseudo = data.get("id_pseudonymization", {})
    id_strategy = id_pseudo.get("strategy", "uuid4")

    tables_cfg = []
    for t in data.get("tables", []):
        cols = []
        for c in t.get("columns", []):
            cols.append(
                ColumnRule(
                    name=c["name"],
                    strategy_name=c["strategy"],
                    params=c.get("params", {}) or {},
                )
            )
        tables_cfg.append(
            TableRule(
                table=t["table"],
                id_column=t.get("id_column", emp_id_col),
                columns=cols,
            )
        )

    audit_log_table = data.get("audit_log_table")

    return ConfigModel(
        employee_table=emp_tbl,
        termination_table=term_tbl,
        employee_id_column=emp_id_col,
        where_clause=where_clause,
        id_strategy=id_strategy,
        tables=tables_cfg,
        audit_log_table=audit_log_table,
        employee_view=emp_view,
    )


# ============================================================
# 4. Основний клас анонімізатора
# ============================================================


class DbAnonymizer:
    def __init__(self, engine: Engine, cfg: ConfigModel):
        self.engine = engine
        self.cfg = cfg

    # ---------- утиліта розбору schema.table ----------

    @staticmethod
    def _split_schema_table(full_name: str) -> tuple[str, str]:
        """
        'test.employees' -> ('test', 'employees')
        'employees' -> ('public', 'employees') умовно (за замовчуванням public)
        """
        if "." in full_name:
            schema, table = full_name.split(".", 1)
            return schema, table
        return "public", full_name

    # ---------- пошук FK, що посилаються на employees.employee_id ----------

    def _discover_employee_fk_constraints(self, conn) -> List[Dict[str, str]]:
        """
        Шукаємо усі FK-констрейнти, які посилаються на self.cfg.employee_table
        (тобто на employees.employee_id).
        """
        emp_schema, emp_table = self._split_schema_table(self.cfg.employee_table)

        sql = """
            SELECT
                n.nspname   AS schema_name,
                c.relname   AS table_name,
                con.conname AS constraint_name,
                pg_get_constraintdef(con.oid) AS constraint_def
            FROM pg_constraint con
            JOIN pg_class c       ON c.oid = con.conrelid       -- referencing table
            JOIN pg_namespace n   ON n.oid = c.relnamespace
            JOIN pg_class p       ON p.oid = con.confrelid      -- referenced table
            JOIN pg_namespace np  ON np.oid = p.relnamespace
            WHERE con.contype = 'f'
              AND p.relname   = :emp_table
              AND np.nspname  = :emp_schema;
        """

        rows = (
            conn.execute(
                text(sql),
                {"emp_table": emp_table, "emp_schema": emp_schema},
            )
            .mappings()
            .all()
        )

        constraints: List[Dict[str, str]] = []
        for r in rows:
            constraints.append(
                {
                    "schema_name": r["schema_name"],
                    "table_name": r["table_name"],
                    "constraint_name": r["constraint_name"],
                    "constraint_def": r["constraint_def"],
                }
            )

        # дедуплікація
        uniq = {
            (c["schema_name"], c["table_name"], c["constraint_name"]): c
            for c in constraints
        }
        return list(uniq.values())

    # ---------- вибір цільових employee_id (оригінальних) ----------

    def _load_target_employee_ids(self, conn) -> List[str]:
        # Використовуємо в’ю, якщо воно явно задане і не порожнє
        if self.cfg.employee_view and str(self.cfg.employee_view).strip():
            employee_source = self.cfg.employee_view
        else:
            employee_source = self.cfg.employee_table

        sql = f"""
            SELECT DISTINCT e.{self.cfg.employee_id_column} AS emp_id
            FROM {employee_source} e
            JOIN {self.cfg.termination_table} t
              ON e.{self.cfg.employee_id_column} = t.{self.cfg.employee_id_column}
            WHERE {self.cfg.where_clause}
        """
        df = pd.read_sql_query(text(sql), conn)
        ids = df["emp_id"].dropna().astype(str).tolist()
        print(f"Найдено {len(ids)} сотрудников для анонимизации.")
        return ids

    # ---------- генерація нових employee_id ----------

    def _generate_employee_id_map(self, employee_ids: List[str]) -> Dict[str, str]:
        if self.cfg.id_strategy.lower() != "uuid4":
            raise ValueError(
                f"Unsupported id_pseudonymization strategy: {self.cfg.id_strategy}"
            )
        mapping = {eid: str(uuid.uuid4()) for eid in employee_ids}
        print(
            f"Сгенерирована карта employee_id -> UUID4 для {len(mapping)} сотрудников."
        )
        return mapping

    # ---------- обробка однієї таблиці ----------

    def _process_table(
        self,
        conn,
        rule: TableRule,
        targets: List[str],
        id_map: Dict[str, str],
    ) -> None:
        if not targets:
            print(f"[{rule.table}] пропущена — нет целевых employee_id.")
            return

        table = rule.table
        id_col = rule.id_column
        print(f"[{table}] загружаем данные для {len(targets)} сотрудников...")

        sql = text(f"SELECT * FROM {table} WHERE {id_col} IN :ids").bindparams(
            bindparam("ids", expanding=True)
        )

        df = pd.read_sql_query(sql, conn, params={"ids": targets})

        if df.empty:
            print(f"[{table}] нет строк для анонимизации.")
            return

        print(f"[{table}] загружено {len(df)} строк.")

        # зберігаємо оригінальні employee_id для WHERE
        orig_ids = df[id_col].astype(str)

        # 1) оновлюємо employee_id по мапі
        df[id_col] = orig_ids.map(id_map)

        # 2) застосовуємо стратегії до інших колонок
        for col_rule in rule.columns:
            col_name = col_rule.name
            if col_name not in df.columns:
                print(f"[{table}] колонка {col_name} не найдена — пропускаем.")
                continue

            strategy = col_rule.build_strategy()
            print(
                f"[{table}] применяем стратегию '{col_rule.strategy_name}' к колонке '{col_name}'..."
            )
            df[col_name] = strategy.apply(df[col_name])

        # 2.1 Нормалізуємо DataFrame:
        #     Замінюємо NaT / NaN / pd.NA на None, щоб Postgres не отримував "NaT"
        df = df.replace({pd.NaT: None}).where(pd.notnull(df), None)

        # 3) пишемо назад у БД (по рядку; обсяг невеликий)
        cols_to_update = list(df.columns)
        set_clause = ", ".join([f"{c} = :{c}" for c in cols_to_update])

        update_sql = text(
            f"""
            UPDATE {table}
            SET {set_clause}
            WHERE {id_col} = :orig_id
            """
        )

        updated = 0
        for i, row in df.iterrows():
            params = row.to_dict()
            params["orig_id"] = orig_ids.iloc[i]
            conn.execute(update_sql, params)
            updated += 1

        print(f"[{table}] обновлено {updated} строк.")

    # ---------- позначити GDPR-запит як оброблений ----------

    def _mark_gdpr_processed(
        self, conn, targets: List[str], id_map: Dict[str, str]
    ) -> None:
        """
        Позначити GDPR-запит як виконаний для тих employee_id,
        які були анонімізовані.

        Важливо:
          - у таблицях employee/terminations employee_id вже замінений на UUID
          - тому оновлюємо по НОВИХ значеннях employee_id
        """
        if not targets:
            return

        # нові employee_id (uuid4), які вже записані в таблицях
        new_ids = [id_map[eid] for eid in targets if eid in id_map]
        if not new_ids:
            print(
                "[mark_gdpr_processed] Warning: new_ids list is empty, nothing to update."
            )
            return

        termination_table = self.cfg.termination_table
        id_col = self.cfg.employee_id_column

        sql = text(
            f"""
            UPDATE {termination_table}
            SET
                gdpr_processed = TRUE,
                gdpr_processed_time = CURRENT_DATE
            WHERE {id_col} IN :ids
            """
        ).bindparams(bindparam("ids", expanding=True))

        res = conn.execute(sql, {"ids": new_ids})
        print(
            f"[{termination_table}] GDPR processed flagged: {res.rowcount} rows updated."
        )

    # ---------- логування запуску GDPR-процесу ----------

    # ---------- логування запуску GDPR-процесу ----------

    def _log_gdpr_run(
        self,
        conn,
        processed_count: int,
        status: str,
        duration_ms: int,
    ) -> None:
        """
        Логування факту запуску GDPR-анонімізації в таблицю,
        яка вказана в YAML-конфігу (audit_log_table).

        Очікується, що в таблиці існують колонки:
          - processed_count INTEGER
          - status          TEXT
          - duration_ms     INTEGER
          - run_time        TIMESTAMPTZ (може мати DEFAULT NOW())
        """
        table = self.cfg.audit_log_table
        if not table:
            print("[audit] audit_log_table не налаштована в YAML, логування пропущено.")
            return

        # schema.table → "schema"."table" (екраніруємо, щоб уникнути проблем з регістром)
        if "." in table:
            schema, tbl = table.split(".", 1)
            full_name = f'"{schema}"."{tbl}"'
        else:
            full_name = table

        sql = text(
            f"""
            INSERT INTO {full_name} (processed_count, status, duration_ms)
            VALUES (:processed_count, :status, :duration_ms)
            """
        )
        conn.execute(
            sql,
            {
                "processed_count": processed_count,
                "status": status,
                "duration_ms": duration_ms,
            },
        )
        print(
            f"[audit] logged run into {full_name}: "
            f"processed_count={processed_count}, status={status}, duration_ms={duration_ms}"
        )

    # ---------- основний сценарій ----------

    def run(self) -> None:
        """
        Головний запуск анонімізації:
        - шукаємо цільових співробітників (gdpr_requested = TRUE і is_active = FALSE)
        - будуємо мапу employee_id -> UUID4
        - тимчасово знімаємо FK, що посилаються на employees.employee_id
        - проганяємо всі таблиці з конфігу
        - позначаємо GDPR-запит як оброблений
        - логуємо запуск в audit.gdpr_run_log
        - повертаємо FK назад
        """
        start_time = time.perf_counter()
        status = "FAILED"
        processed_count = 0

        with self.engine.begin() as conn:
            # sanity-check
            now = conn.execute(text("SELECT now()")).scalar()
            print("✅ Connected to Cloud SQL. Current time:", now)

            # 1. Кого анонімізуємо? (оригінальні employee_id)
            targets = self._load_target_employee_ids(conn)
            processed_count = len(targets)
            if not targets:
                print(
                    "Нет сотрудников, которые удовлетворяют условиям (GDPR requested + inactive)."
                )
                # у цьому випадку лог не пишемо, бо фактично анонімізації не було
                return

            # 2. Генерація мапи employee_id -> uuid4
            id_map = self._generate_employee_id_map(targets)

            # 3. Знаходимо і тимчасово вимикаємо FK, які дивляться на employees
            fk_constraints = self._discover_employee_fk_constraints(conn)
            if fk_constraints:
                print(
                    f"Найдено {len(fk_constraints)} FK-констрейнтов на employees.employee_id, временно отключаем..."
                )
                for fk in fk_constraints:
                    ddl = (
                        f'ALTER TABLE "{fk["schema_name"]}"."{fk["table_name"]}" '
                        f'DROP CONSTRAINT "{fk["constraint_name"]}"'
                    )
                    print(
                        "  DROP",
                        fk["schema_name"],
                        fk["table_name"],
                        fk["constraint_name"],
                    )
                    conn.execute(text(ddl))
            else:
                print(
                    "FK-констрейнты, ссылающиеся на employees.employee_id, не найдены."
                )

            success = False
            try:
                # 4. Обрабатываем все таблицы согласно конфигу
                for table_rule in self.cfg.tables:
                    self._process_table(conn, table_rule, targets, id_map)

                # 5. Позначаємо GDPR-запит як оброблений (по новим employee_id)
                self._mark_gdpr_processed(conn, targets, id_map)

                success = True
                status = "SUCCESS"
            finally:
                duration_ms = int((time.perf_counter() - start_time) * 1000)

                # 6. Логируем запуск GDPR-процесу (навіть якщо FK не вдалося повернути)
                try:
                    self._log_gdpr_run(conn, processed_count, status, duration_ms)
                except Exception as e:
                    print(f"❗ Failed to log GDPR run: {e}")

                # 7. Возвращаем FK обратно только если всё прошло успешно
                if fk_constraints:
                    if success:
                        print("Восстанавливаем FK-констрейнты...")
                        for fk in fk_constraints:
                            ddl = (
                                f'ALTER TABLE "{fk["schema_name"]}"."{fk["table_name"]}" '
                                f'ADD CONSTRAINT "{fk["constraint_name"]}" {fk["constraint_def"]}'
                            )
                            print(
                                "  ADD",
                                fk["schema_name"],
                                fk["table_name"],
                                fk["constraint_name"],
                            )
                            conn.execute(text(ddl))
                    else:
                        print(
                            "❗ Во время анонимизации произошла ошибка. "
                            "Транзакция будет откатена, FK останутся в исходном состоянии."
                        )

        print("✅ Анонимизация завершена.")


# ============================================================
# 5. CLI entrypoint
# ============================================================


def main():
    parser = argparse.ArgumentParser(
        description="GDPR-анонимизатор данных (pandas + PostgreSQL)."
    )
    parser.add_argument(
        "--yaml",
        default="/home/airflow/gcs/data/config/anonym_config.yaml",
        help="Путь к YAML-конфигу с правилами анонимизации.",
    )
    parser.add_argument(
        "--db-config",
        default="/home/airflow/gcs/data/config/db_config.ini",
        help="Путь к INI-файлу с настройками подключения к Cloud SQL.",
    )

    args = parser.parse_args()

    engine = create_engine_from_ini(args.db_config)

    cfg = load_yaml_config(args.yaml)
    anonymizer = DbAnonymizer(engine, cfg)
    anonymizer.run()


if __name__ == "__main__":
    main()
