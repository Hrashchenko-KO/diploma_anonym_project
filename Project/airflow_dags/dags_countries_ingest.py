from airflow import DAG
from airflow.operators.bash import BashOperator
from datetime import datetime, timedelta

BASE = "/home/airflow/gcs/data"

with DAG(
    dag_id="countries_full_ingest",
    start_date=datetime(2025, 1, 1),
    schedule_interval="0 3 * * *",
    catchup=False,
    default_args={"retries": 1, "retry_delay": timedelta(minutes=3)},
    tags=["countries", "ingest"],
) as dag:

    step_1_countries = BashOperator(
        task_id="get_countries",
        bash_command=f"python {BASE}/get_countries.py",
    )

    step_2_eu_members = BashOperator(
        task_id="get_eu_member_states",
        bash_command=f"python {BASE}/get_eu_member_states.py",
    )

    step_1_countries >> step_2_eu_members
