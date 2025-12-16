from datetime import datetime, timedelta

from airflow import DAG
from airflow.operators.bash import BashOperator


BASE_PATH = "/home/airflow/gcs/data"

with DAG(
    dag_id="gdpr_anonymizer_framework",
    start_date=datetime(2025, 1, 1),
    schedule_interval="0 2 * * *",
    catchup=False,
    default_args={
        "retries": 1,
        "retry_delay": timedelta(minutes=5),
    },
    tags=["gdpr", "anonymizer"],
) as dag:

    run_anonymizer = BashOperator(
        task_id="run_anonymizer_framework",
        bash_command=f"python {BASE_PATH}/anonymizer_framework.py",
    )
