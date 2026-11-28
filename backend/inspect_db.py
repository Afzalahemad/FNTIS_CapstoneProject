"""
Database Table Inspector for NetPulse / FNTIS
Usage:
  python inspect_db.py                  # Lists all tables, columns, and row counts
  python inspect_db.py users            # Prints the first 5 rows of the 'users' table
  python inspect_db.py <table_name> <N> # Prints the first N rows of <table_name>
"""
import sys
import os
from sqlalchemy import inspect, text

# Add backend directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app.core import database

def inspect_database():
    database.init_engine()
    engine = database.engine
    inspector = inspect(engine)
    tables = inspector.get_table_names()

    # If specific table requested via CLI args: python inspect_db.py <table_name> [limit]
    if len(sys.argv) > 1:
        tbl_arg = sys.argv[1].lower()
        limit = int(sys.argv[2]) if len(sys.argv) > 2 else 5

        matched = [t for t in tables if t.lower() == tbl_arg]
        if not matched:
            print(f"Error: Table '{tbl_arg}' not found.")
            print(f"Available tables: {', '.join(tables)}")
            return

        target_table = matched[0]
        print("=" * 80)
        print(f"RETRIEVING RECORDS: {target_table.upper()} (Limit: {limit})")
        print("=" * 80)

        with engine.connect() as conn:
            result = conn.execute(text(f"SELECT * FROM {target_table} LIMIT {limit}"))
            keys = list(result.keys())
            rows = result.fetchall()

            if not rows:
                print(f"Table '{target_table}' has 0 records.")
            else:
                for idx, row in enumerate(rows, 1):
                    print(f"\n--- [Row {idx}] ---")
                    for k, v in zip(keys, row):
                        print(f"  {k:<20}: {v}")
        print("\n" + "=" * 80)
        return

    # Default: List all tables and row counts
    print("=" * 80)
    print(f"DATABASE URL : {engine.url}")
    print(f"TOTAL TABLES : {len(tables)}")
    print("=" * 80)

    with engine.connect() as conn:
        for tbl in tables:
            columns = inspector.get_columns(tbl)
            col_summary = ", ".join(f"{c['name']} ({c['type']})" for c in columns)
            try:
                row_count = conn.execute(text(f"SELECT COUNT(*) FROM {tbl}")).scalar()
            except Exception:
                row_count = "N/A"
            print(f"\n[TABLE] {tbl.upper()} -> {row_count} records")
            print(f"  Columns: {col_summary}")

    print("\n" + "=" * 80)
    print("Tip: Run 'python inspect_db.py <table_name>' to view table rows.")
    print("=" * 80)

if __name__ == "__main__":
    inspect_database()
