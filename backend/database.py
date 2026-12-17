import os
import psycopg
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")


def get_db_connection():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured.")

    return psycopg.connect(DATABASE_URL)

def create_scan_history_table():
    conn = get_db_connection()

    try:
         with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id SERIAL PRIMARY KEY,
                    language VARCHAR(50) NOT NULL,
                    total_findings INTEGER NOT NULL,
                    severity_summary JSONB NOT NULL,
                    findings JSONB NOT NULL,
                    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
                );
            """)

         conn.commit()

    finally:
        conn.close()

# NEW FUNCTION: Security Policies Table
def create_security_policies_table():
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS security_policies (
                    id SERIAL PRIMARY KEY,
                    name VARCHAR(150) NOT NULL,
                    description TEXT,
                    rule_id VARCHAR(20) NOT NULL UNIQUE,
                    severity VARCHAR(10) NOT NULL
                        CHECK (severity IN ('HIGH', 'MEDIUM', 'LOW')),
                    enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMP WITH TIME ZONE
                        DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP WITH TIME ZONE
                        DEFAULT CURRENT_TIMESTAMP
                );
            """)

        conn.commit()

    finally:
        conn.close()

# NEW FUNCTION: Insert Default Security Policies
def seed_security_policies():
    policies = [
        (
            "Prevent unsafe eval() usage",
            "Detect use of eval() that can execute untrusted expressions.",
            "SCG001",
            "HIGH"
        ),
        (
            "Prevent unsafe exec() usage",
            "Detect use of exec() that can execute arbitrary code.",
            "SCG002",
            "HIGH"
        ),
        (
            "Detect unsafe pickle deserialization",
            "Detect unsafe pickle.load() and pickle.loads() usage.",
            "SCG003",
            "HIGH"
        ),
        (
            "Detect weak hashing algorithms",
            "Detect use of weak MD5 and SHA1 hashing algorithms.",
            "SCG004",
            "MEDIUM"
        ),
        (
            "Prevent unsafe shell execution",
            "Detect subprocess calls using shell=True.",
            "SCG005",
            "HIGH"
        ),
        (
            "Detect hardcoded secrets",
            "Detect hardcoded passwords, API keys and other secrets.",
            "SCG006",
            "HIGH"
        ),
        (
            "Prevent SQL injection",
            "Detect potentially unsafe dynamic SQL queries.",
            "SCG007",
            "HIGH"
        )
    ]

    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.executemany(
                """
                INSERT INTO security_policies
                (name, description, rule_id, severity)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (rule_id) DO NOTHING
                """,
                policies
            )

        conn.commit()

    finally:
        conn.close()
