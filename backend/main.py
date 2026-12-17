
import psycopg
from psycopg.types.json import Jsonb

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from scanner import scan_python_code
from database import (
    get_db_connection,
    create_scan_history_table,
    create_security_policies_table,
    seed_security_policies
)


app = FastAPI(
    title="SecureCode Gate API",
    description="Application Security and Policy Governance Platform",
    version="1.0.0"
)


@app.on_event("startup")
def startup_event():
    create_scan_history_table()
    create_security_policies_table()
    seed_security_policies()


import os

ALLOWED_ORIGINS = os.getenv(
    "FRONTEND_URL",
    "http://localhost:3000,http://127.0.0.1:3000"
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in ALLOWED_ORIGINS],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Request Models

class ScanRequest(BaseModel):
    source_code: str = Field(
        min_length=1,
        max_length=100000
    )


class PolicyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    description: str = ""
    rule_id: str = Field(min_length=1, max_length=20)
    severity: str


class PolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=150)
    description: str | None = None
    severity: str | None = None
    enabled: bool | None = None


# Home and Health Endpoints

@app.get("/")
def home():
    return {
        "message": "Welcome to SecureCode Gate API",
        "status": "running"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }


# Scan Endpoint with Policy Enforcement

@app.post("/scan")
def scan_code(request: ScanRequest):
    try:
        # Retrieve currently enabled security policies from Neon.
        conn = get_db_connection()

        try:
            with conn.cursor() as cursor:
                cursor.execute("""
                    SELECT rule_id
                    FROM security_policies
                    WHERE enabled = TRUE
                """)

                enabled_rules = {
                    row[0] for row in cursor.fetchall()
                }

        finally:
            conn.close()

        # Run only the enabled scanner rules.
        findings = scan_python_code(
            request.source_code,
            enabled_rules=enabled_rules
        )

        severity_summary = {
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        for finding in findings:
            severity = finding["severity"]

            if severity in severity_summary:
                severity_summary[severity] += 1

        # Save scan results in database.
        conn = get_db_connection()

        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO scan_history
                    (language, total_findings, severity_summary, findings)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (
                        "python",
                        len(findings),
                        Jsonb(severity_summary),
                        Jsonb(findings)
                    )
                )

            conn.commit()

        finally:
            conn.close()

        return {
            "status": "completed",
            "language": "python",
            "total_findings": len(findings),
            "severity_summary": severity_summary,
            "findings": findings,
            "history_saved": True
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        ) from error

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail="The scan could not be completed or saved."
        ) from error


# Scan History Endpoint

@app.get("/history")
def get_scan_history():
    try:
        conn = get_db_connection()

        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT
                        id,
                        language,
                        total_findings,
                        severity_summary,
                        findings,
                        created_at
                    FROM scan_history
                    ORDER BY created_at DESC
                    LIMIT 50
                    """
                )

                rows = cursor.fetchall()

            return [
                {
                    "id": row[0],
                    "language": row[1],
                    "total_findings": row[2],
                    "severity_summary": row[3],
                    "findings": row[4],
                    "created_at": row[5]
                }
                for row in rows
            ]

        finally:
            conn.close()

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve scan history."
        ) from error

@app.get("/baseline/{baseline_id}/{current_id}")
def compare_scans(baseline_id: int, current_id: int):
    try:
        if baseline_id == current_id:
            raise HTTPException(
                status_code=400,
                detail="Baseline and current scan IDs must be different."
            )

        conn = get_db_connection()

        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT id, language, findings
                    FROM scan_history
                    WHERE id IN (%s, %s)
                    """,
                    (baseline_id, current_id)
                )

                rows = cursor.fetchall()

            scans = {row[0]: row for row in rows}

            if baseline_id not in scans:
                raise HTTPException(
                    status_code=404,
                    detail=f"Baseline scan {baseline_id} not found."
                )

            if current_id not in scans:
                raise HTTPException(
                    status_code=404,
                    detail=f"Current scan {current_id} not found."
                )

            baseline = scans[baseline_id]
            current = scans[current_id]

            if baseline[1] != current[1]:
                raise HTTPException(
                    status_code=400,
                    detail="Cannot compare scans with different languages."
                )

            baseline_findings = baseline[2] or []
            current_findings = current[2] or []

            def finding_key(finding):
                return (
                    finding.get("rule_id"),
                    finding.get("line"),
                    finding.get("name")
                )

            baseline_map = {
                finding_key(finding): finding
                for finding in baseline_findings
            }

            current_map = {
                finding_key(finding): finding
                for finding in current_findings
            }

            baseline_keys = set(baseline_map)
            current_keys = set(current_map)

            new_findings = [
                current_map[key]
                for key in current_keys - baseline_keys
            ]

            resolved_findings = [
                baseline_map[key]
                for key in baseline_keys - current_keys
            ]

            unchanged_findings = [
                current_map[key]
                for key in current_keys & baseline_keys
            ]

            return {
                "status": "comparison_completed",
                "baseline_scan_id": baseline_id,
                "current_scan_id": current_id,
                "summary": {
                    "baseline_findings": len(baseline_findings),
                    "current_findings": len(current_findings),
                    "new_findings": len(new_findings),
                    "resolved_findings": len(resolved_findings),
                    "unchanged_findings": len(unchanged_findings)
                },
                "new_findings": new_findings,
                "resolved_findings": resolved_findings,
                "unchanged_findings": unchanged_findings
            }

        finally:
            conn.close()

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail="Could not compare scan results."
        ) from error


# Security Policy Endpoints

@app.get("/policies")
def get_policies():
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT id, name, description, rule_id,
                       severity, enabled, created_at, updated_at
                FROM security_policies
                ORDER BY rule_id
            """)

            rows = cursor.fetchall()

        return [
            {
                "id": row[0],
                "name": row[1],
                "description": row[2],
                "rule_id": row[3],
                "severity": row[4],
                "enabled": row[5],
                "created_at": row[6],
                "updated_at": row[7]
            }
            for row in rows
        ]

    finally:
        conn.close()


@app.post("/policies", status_code=201)
def create_policy(policy: PolicyCreate):
    if policy.severity not in ("HIGH", "MEDIUM", "LOW"):
        raise HTTPException(
            status_code=400,
            detail="Severity must be HIGH, MEDIUM, or LOW."
        )

    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO security_policies
                (name, description, rule_id, severity)
                VALUES (%s, %s, %s, %s)
                RETURNING id, name, description, rule_id,
                          severity, enabled
            """, (
                policy.name,
                policy.description,
                policy.rule_id,
                policy.severity
            ))

            row = cursor.fetchone()

        conn.commit()

        return {
            "id": row[0],
            "name": row[1],
            "description": row[2],
            "rule_id": row[3],
            "severity": row[4],
            "enabled": row[5]
        }

    except psycopg.errors.UniqueViolation:
        conn.rollback()
        raise HTTPException(
            status_code=409,
            detail="A policy with this rule ID already exists."
        )

    finally:
        conn.close()


@app.put("/policies/{policy_id}")
def update_policy(policy_id: int, policy: PolicyUpdate):
    updates = policy.model_dump(exclude_unset=True)

    if not updates:
        raise HTTPException(
            status_code=400,
            detail="No policy fields provided for update."
        )

    if "severity" in updates and updates["severity"] not in (
        "HIGH", "MEDIUM", "LOW"
    ):
        raise HTTPException(
            status_code=400,
            detail="Severity must be HIGH, MEDIUM, or LOW."
        )

    assignments = []
    values = []

    for field, value in updates.items():
        assignments.append(f"{field} = %s")
        values.append(value)

    assignments.append("updated_at = CURRENT_TIMESTAMP")
    values.append(policy_id)

    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                f"""
                UPDATE security_policies
                SET {", ".join(assignments)}
                WHERE id = %s
                RETURNING id, name, description, rule_id,
                          severity, enabled
                """,
                values
            )

            row = cursor.fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="Policy not found."
            )

        conn.commit()

        return {
            "id": row[0],
            "name": row[1],
            "description": row[2],
            "rule_id": row[3],
            "severity": row[4],
            "enabled": row[5]
        }

    finally:
        conn.close()


@app.delete("/policies/{policy_id}")
def delete_policy(policy_id: int):
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                DELETE FROM security_policies
                WHERE id = %s
                RETURNING id
                """,
                (policy_id,)
            )

            row = cursor.fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="Policy not found."
            )

        conn.commit()

        return {
            "message": "Policy deleted successfully.",
            "id": row[0]
        }

    finally:
        conn.close()
