import atexit
import io
import logging
from configparser import ConfigParser
from dataclasses import dataclass
import polars as pl
import requests
from google.cloud.sql.connector import Connector
from sqlalchemy import create_engine, text


# -----------------------------
# Logging
# -----------------------------
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger("eu_ingest_polars")


# -----------------------------
# Config
# -----------------------------
@dataclass
class AppConfig:
    instance: str
    db_user: str
    db_pass: str
    db_name: str
    schema: str
    enable_iam_auth: bool
    eu_endpoint: str
    eu_timeout: int

    @classmethod
    def from_ini(cls, path="db_config.ini") -> "AppConfig":
        cfg = ConfigParser()
        cfg.read(path)
        return cls(
            instance=cfg.get("cloudsql", "INSTANCE"),
            db_user=cfg.get("cloudsql", "DB_USER"),
            db_pass=cfg.get("cloudsql", "DB_PASS"),
            db_name=cfg.get("cloudsql", "DB_NAME"),
            schema=cfg.get("cloudsql", "SCHEMA"),
            enable_iam_auth=cfg.getboolean(
                "cloudsql", "ENABLE_IAM_AUTH", fallback=True
            ),
            eu_endpoint=cfg.get(
                "euvoc",
                "ENDPOINT",
                fallback="https://publications.europa.eu/webapi/rdf/sparql",
            ),
            eu_timeout=cfg.getint("euvoc", "TIMEOUT_SECONDS", fallback=60),
        )


# -----------------------------
# Cloud SQL Engine (pg8000 + Connector)
# -----------------------------
class CloudSqlEngine:
    def __init__(self, cfg: AppConfig):
        self._cfg = cfg
        self._connector = Connector()
        self._engine = create_engine(
            "postgresql+pg8000://",
            creator=self._get_conn,
            pool_pre_ping=True,
        )
        atexit.register(self.close)

    def _get_conn(self):
        return self._connector.connect(
            self._cfg.instance,
            "pg8000",
            user=self._cfg.db_user,
            password=self._cfg.db_pass,
            db=self._cfg.db_name,
            enable_iam_auth=self._cfg.enable_iam_auth,
        )

    @property
    def engine(self):
        return self._engine

    def close(self):
        try:
            self._connector.close()
        except Exception:
            pass


# -----------------------------
# EU Vocabularies (SPARQL) Client
# -----------------------------
class EUVocabClient:
    def __init__(self, endpoint: str, timeout: int = 60):
        self.endpoint = endpoint
        self.timeout = timeout

    def _run_csv(self, query: str) -> pl.DataFrame:
        r = requests.get(
            self.endpoint,
            params={"query": query, "format": "text/csv", "timeout": 0},
            timeout=self.timeout,
        )
        r.raise_for_status()
        # читаем CSV напрямую из bytes, без файлов
        return pl.read_csv(io.BytesIO(r.content))

    def get_eu_members(self) -> pl.DataFrame:
        q = r"""
        PREFIX euvoc: <http://publications.europa.eu/ontology/euvoc#>
        PREFIX org:   <http://www.w3.org/ns/org#>
        PREFIX skosxl:<http://www.w3.org/2008/05/skos-xl#>
        PREFIX skos:  <http://www.w3.org/2004/02/skos/core#>
        PREFIX dct:   <http://purl.org/dc/terms/>

        SELECT DISTINCT ?country_uri ?country_en ?longLabel_en ?protocol_order
        FROM <http://publications.europa.eu/resource/authority/country>
        WHERE {
          VALUES ?organisation { <http://publications.europa.eu/resource/authority/corporate-body/EURUN> }
          ?country_uri a skos:Concept .
          ?country_uri euvoc:order ?protocol_order .
          ?country_uri org:hasMembership ?membership .
          ?membership  org:organization   ?organisation .

          OPTIONAL {
            ?country_uri skosxl:altLabel ?long .
            ?long dct:type <http://publications.europa.eu/resource/authority/label-type/LONGLABEL> .
            ?long skosxl:literalForm ?longLabel_en .
            FILTER (lang(?longLabel_en) = "en")
            FILTER NOT EXISTS { ?long euvoc:endDate ?endDate }
          }

          ?country_uri skos:prefLabel ?country_label_en .
          BIND(STR(?country_label_en) AS ?country_en)
          FILTER (lang(?country_label_en) = "en")
        }
        ORDER BY ?protocol_order
        """
        df = self._run_csv(q)
        return df.rename(
            {
                "country_uri": "country_uri",
                "country_en": "name_en",
                "longLabel_en": "long_name_en",
                "protocol_order": "protocol_order",
            }
        )

    def get_country_codes(self) -> pl.DataFrame:
        q = r"""
        PREFIX dct:   <http://purl.org/dc/terms/>
        PREFIX euvoc: <http://publications.europa.eu/ontology/euvoc#>
        PREFIX owl:   <http://www.w3.org/2002/07/owl#>
        PREFIX rdf:   <http://www.w3.org/1999/02/22-rdf-syntax-ns#>
        PREFIX skos:  <http://www.w3.org/2004/02/skos/core#>

        SELECT ?country_uri ?ISO_31661_alpha3
               ?interinstitutional_style_guide_code ?ISO_31661_alpha2 ?ISO_31661_num
        WHERE {
          ?country_uri a skos:Concept .
          ?country_uri skos:inScheme <http://publications.europa.eu/resource/authority/country/0001> .

          OPTIONAL {
            ?country_uri euvoc:xlNotation ?n2 .
            ?n2 rdf:value ?ISO_31661_alpha2 .
            ?n2 dct:type <http://publications.europa.eu/resource/authority/notation-type/ISO_3166_1_ALPHA_2> .
          }
          OPTIONAL {
            ?country_uri euvoc:xlNotation ?n3 .
            ?n3 rdf:value ?ISO_31661_alpha3 .
            ?n3 dct:type <http://publications.europa.eu/resource/authority/notation-type/ISO_3166_1_ALPHA_3> .
          }
          OPTIONAL {
            ?country_uri euvoc:xlNotation ?nn .
            ?nn rdf:value ?ISO_31661_num .
            ?nn dct:type <http://publications.europa.eu/resource/authority/notation-type/ISO_3166_1_NUM> .
          }
          OPTIONAL {
            ?country_uri euvoc:xlNotation ?ns .
            ?ns rdf:value ?interinstitutional_style_guide_code .
            ?ns dct:type <http://publications.europa.eu/resource/authority/notation-type/ISG_COU> .
          }

          FILTER NOT EXISTS { ?country_uri owl:deprecated ?dep }
          FILTER NOT EXISTS { ?country_uri euvoc:status <http://publications.europa.eu/resource/authority/concept-status/RETIRED> }
        }
        ORDER BY ?country_uri
        """
        df = self._run_csv(q)
        return df.rename(
            {
                "country_uri": "country_uri",
                "ISO_31661_alpha2": "iso2",
                "ISO_31661_alpha3": "iso3",
                "ISO_31661_num": "iso_num",
                "interinstitutional_style_guide_code": "isg_code",
            }
        ).select(["country_uri", "iso2", "iso3", "iso_num", "isg_code"])


# -----------------------------
# Repository (DDL + Upsert)
# -----------------------------
class EURepo:
    def __init__(self, engine, schema: str = "prj"):
        self.engine = engine
        self.schema = schema
        self.table = f"{self.schema}.eu_member_states"  # удобный алиас

    def ensure_schema_and_search_path(self):
        with self.engine.begin() as conn:
            conn.exec_driver_sql(f"CREATE SCHEMA IF NOT EXISTS {self.schema}")
            # чтобы без постоянной квалификации можно было, но мы всё равно укажем схему явно
            conn.exec_driver_sql(f"SET search_path TO {self.schema}, public")

    def ensure_table(self):
        self.ensure_schema_and_search_path()
        ddl_table = f"""
        CREATE TABLE IF NOT EXISTS {self.table} (
          country_uri    text PRIMARY KEY,
          name_en        text NOT NULL,
          long_name_en   text,
          protocol_order integer,
          iso2           text,
          iso3           text,
          iso_num        integer,
          isg_code       text,
          loaded_at      timestamptz NOT NULL DEFAULT now()
        );
        """
        ddl_index = f"CREATE INDEX IF NOT EXISTS idx_eu_ms_protocol ON {self.table} (protocol_order);"
        with self.engine.begin() as conn:
            conn.exec_driver_sql(ddl_table)  # отдельным вызовом
            conn.exec_driver_sql(ddl_index)  # отдельным вызовом

    def upsert(self, df: pl.DataFrame) -> int:
        df = df.with_columns(
            [
                pl.col("protocol_order").cast(pl.Int64, strict=False),
                pl.col("iso_num").cast(pl.Int64, strict=False),
            ]
        ).unique(subset=["country_uri"])

        rows = [
            {
                "country_uri": r[0],
                "name_en": r[1],
                "long_name_en": r[2],
                "protocol_order": r[3],
                "iso2": r[4],
                "iso3": r[5],
                "iso_num": r[6],
                "isg_code": r[7],
            }
            for r in zip(
                df["country_uri"].to_list(),
                df["name_en"].to_list(),
                (
                    df["long_name_en"].to_list()
                    if "long_name_en" in df.columns
                    else [None] * df.height
                ),
                df["protocol_order"].to_list(),
                (df["iso2"].to_list() if "iso2" in df.columns else [None] * df.height),
                (df["iso3"].to_list() if "iso3" in df.columns else [None] * df.height),
                df["iso_num"].to_list(),
                (
                    df["isg_code"].to_list()
                    if "isg_code" in df.columns
                    else [None] * df.height
                ),
            )
        ]

        upsert_sql = f"""
        INSERT INTO {self.table}
          (country_uri, name_en, long_name_en, protocol_order, iso2, iso3, iso_num, isg_code)
        VALUES
          (:country_uri, :name_en, :long_name_en, :protocol_order, :iso2, :iso3, :iso_num, :isg_code)
        ON CONFLICT (country_uri) DO UPDATE SET
          name_en = EXCLUDED.name_en,
          long_name_en = EXCLUDED.long_name_en,
          protocol_order = EXCLUDED.protocol_order,
          iso2 = EXCLUDED.iso2,
          iso3 = EXCLUDED.iso3,
          iso_num = EXCLUDED.iso_num,
          isg_code = EXCLUDED.isg_code,
          loaded_at = now();
        """

        with self.engine.begin() as conn:
            conn.execute(text(upsert_sql), rows)
        return len(rows)


# -----------------------------
# Service (orchestration)
# -----------------------------
class EUIngestionService:
    def __init__(self, cfg: AppConfig):
        self.cfg = cfg
        self.db = CloudSqlEngine(cfg)
        self.repo = EURepo(self.db.engine)
        self.client = EUVocabClient(cfg.eu_endpoint, cfg.eu_timeout)

    def run(self) -> int:
        log.info("Fetching EU member states (polars)…")
        df_members = self.client.get_eu_members()
        log.info("Fetched %d member rows", df_members.height)

        log.info("Fetching country codes (polars)…")
        df_codes = self.client.get_country_codes()
        log.info("Fetched %d code rows", df_codes.height)

        # JOIN по country_uri (left join, чтобы не терять членов ЕС)
        df = df_members.join(df_codes, on="country_uri", how="left")

        # Обеспечим детерминированный порядок (по протокольному номеру)
        if "protocol_order" in df.columns:
            df = df.sort("protocol_order")

        # DDL + UPSERT
        self.repo.ensure_table()
        n = self.repo.upsert(df)
        log.info("Upserted %d rows into eu_member_states", n)
        return n

    def close(self):
        self.db.close()


# -----------------------------
# CLI entry
# -----------------------------
def main():
    cfg = AppConfig.from_ini("/home/airflow/gcs/data/config/db_config.ini")
    svc = EUIngestionService(cfg)
    try:
        total = svc.run()
        log.info("Done. Total rows processed: %d", total)
    finally:
        svc.close()


if __name__ == "__main__":
    main()
