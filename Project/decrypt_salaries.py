# view_salary.py

from decimal import Decimal
from sqlalchemy import text
import db  # db.engine + db.kms_decrypt_value


EMPLOYEE_ID = "E001221"


def view_employee_salary(employee_id: int):
    with db.engine.begin() as conn:
        row = (
            conn.execute(
                text(
                    """
                    SELECT
                        employee_id,
                        base_salary,
                        bonus_amount
                    FROM prj.salaries
                    WHERE employee_id = :employee_id
                    """
                ),
                {"employee_id": employee_id},
            )
            .mappings()
            .first()
        )

    if row is None:
        print(f"Employee {employee_id} not found ❌")
        return

    enc_base = row["base_salary"]
    enc_bonus = row["bonus_amount"]

    # ---- decrypt ----
    base_plain = db.kms_decrypt_value(enc_base) if enc_base is not None else None
    bonus_plain = db.kms_decrypt_value(enc_bonus) if enc_bonus is not None else None

    # привести к Decimal
    if base_plain is not None and not isinstance(base_plain, Decimal):
        base_plain = Decimal(str(base_plain))
    if bonus_plain is not None and not isinstance(bonus_plain, Decimal):
        bonus_plain = Decimal(str(bonus_plain))

    print("====================================")
    print(f"Employee: {employee_id}")
    print(f"Base salary : {base_plain}")
    print(f"Bonus amount: {bonus_plain}")
    print("====================================")


if __name__ == "__main__":
    view_employee_salary(EMPLOYEE_ID)
