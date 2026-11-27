from django.apps import AppConfig
from django.db.models.signals import post_migrate


def install_database_security_triggers(sender, **kwargs):
    """
    Phase 3 (Hotel-Specific Rule #4):
    Enforce mandatory Business Rules at the Database Engine level (Triggers)
    so rules cannot be bypassed even outside the web UI.
    Supports both SQLite and PostgreSQL.
    """
    from django.db import connection

    vendor = connection.vendor
    with connection.cursor() as cursor:
        if vendor == "sqlite":
            # Prevent check-out at DB level if paid_amount < total_amount
            cursor.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_prevent_unpaid_checkout
                BEFORE UPDATE OF status ON hotel_ops_booking
                WHEN NEW.status = 'CHECKED_OUT' AND NEW.paid_amount < NEW.total_amount
                BEGIN
                    SELECT RAISE(ABORT, 'FORCED_BUSINESS_LOGIC: Cannot check-out with unpaid balance');
                END;
                """
            )
            # Prevent negative menu stock at DB level
            cursor.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_prevent_negative_stock
                BEFORE UPDATE OF stock_qty ON hotel_ops_menuitem
                WHEN NEW.stock_qty < 0
                BEGIN
                    SELECT RAISE(ABORT, 'DB_CONSTRAINT: Menu stock cannot drop below zero');
                END;
                """
            )
        elif vendor == "postgresql":
            cursor.execute(
                """
                CREATE OR REPLACE FUNCTION fn_prevent_unpaid_checkout()
                RETURNS TRIGGER AS $$
                BEGIN
                    IF NEW.status = 'CHECKED_OUT' AND NEW.paid_amount < NEW.total_amount THEN
                        RAISE EXCEPTION 'FORCED_BUSINESS_LOGIC: Cannot check-out with unpaid balance';
                    END IF;
                    RETURN NEW;
                END;
                $$ LANGUAGE plpgsql;

                DROP TRIGGER IF EXISTS trg_prevent_unpaid_checkout ON hotel_ops_booking;
                CREATE TRIGGER trg_prevent_unpaid_checkout
                BEFORE UPDATE OF status ON hotel_ops_booking
                FOR EACH ROW EXECUTE FUNCTION fn_prevent_unpaid_checkout();
                """
            )


class HotelOpsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "hotel_ops"
    verbose_name = "Hotel Operations & Subsystems"

    def ready(self) -> None:
        post_migrate.connect(install_database_security_triggers, sender=self)
