# encrypt_salaries.py

from decimal import Decimal
from sqlalchemy import text

import db


def migrate_salaries():

    with db.engine.begin() as conn:
        rows = (
            conn.execute(
                text(
                    """
                SELECT
                    employee_id,
                    base_salary_old,
                    bonus_amount_old
                FROM prj.salaries
                WHERE
                    (base_salary_old IS NOT NULL AND base_salary IS NULL)
                    OR
                    (bonus_amount_old IS NOT NULL AND bonus_amount IS NULL)
                """
                )
            )
            .mappings()
            .all()
        )

        print(f"Found {len(rows)} rows to migrate")

        for r in rows:
            emp_id = r["employee_id"]
            base_old = r["base_salary_old"]
            bonus_old = r["bonus_amount_old"]

            if base_old is not None and not isinstance(base_old, Decimal):
                base_old = Decimal(str(base_old))
            if bonus_old is not None and not isinstance(bonus_old, Decimal):
                bonus_old = Decimal(str(bonus_old))

            enc_base = db.kms_encrypt_value(base_old) if base_old is not None else None
            enc_bonus = (
                db.kms_encrypt_value(bonus_old) if bonus_old is not None else None
            )

            conn.execute(
                text(
                    """
                    UPDATE prj.salaries
                    SET
                        base_salary  = COALESCE(:base_salary, base_salary),
                        bonus_amount = COALESCE(:bonus_amount, bonus_amount)
                    WHERE employee_id = :employee_id
                    """
                ),
                {
                    "employee_id": emp_id,
                    "base_salary": enc_base,
                    "bonus_amount": enc_bonus,
                },
            )

        print("Migration finished ✅")


if __name__ == "__main__":
    migrate_salaries()
