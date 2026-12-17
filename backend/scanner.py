
import ast


class SecurityScanner(ast.NodeVisitor):

    def __init__(self, enabled_rules=None):
        self.findings = []
        self.dynamic_sql_vars = set()

        # Enable all rules by default.
        self.enabled_rules = enabled_rules if enabled_rules is not None else {
            "SCG001", "SCG002", "SCG003", "SCG004",
            "SCG005", "SCG006", "SCG007"
        }

    def is_rule_enabled(self, rule_id):
        return rule_id in self.enabled_rules

    def add_finding(self, rule_id, name, severity, node, description, recommendation):
        self.findings.append({
            "rule_id": rule_id,
            "name": name,
            "severity": severity,
            "line": node.lineno,
            "description": description,
            "recommendation": recommendation
        })

    def get_call_name(self, node):
        if isinstance(node, ast.Name):
            return node.id

        if isinstance(node, ast.Attribute):
            parent = self.get_call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr

        return ""

    # SCG006: Hardcoded Secret Detection

    def is_secret_variable(self, name):
        name = name.lower().replace("-", "_")

        secret_names = {
            "password", "passwd", "pwd",
            "secret", "api_key", "apikey",
            "access_token", "auth_token",
            "client_secret", "private_key"
        }

        if name in secret_names:
            return True

        parts = set(name.split("_"))

        sensitive_keywords = {
            "password", "passwd", "pwd",
            "secret", "token"
        }

        if parts.intersection(sensitive_keywords):
            return True

        if {"api", "key"}.issubset(parts):
            return True

        if {"private", "key"}.issubset(parts):
            return True

        return False

    def is_placeholder(self, value):
        placeholders = {
            "", "your_api_key", "your_password",
            "changeme", "change_me", "example",
            "dummy", "placeholder", "redacted",
            "test", "none", "null"
        }

        return value.strip().lower() in placeholders

    def check_hardcoded_secret(self, target, value):
        if not self.is_rule_enabled("SCG006"):
            return

        if not isinstance(value, ast.Constant):
            return

        if not isinstance(value.value, str):
            return

        if not isinstance(target, ast.Name):
            return

        if not self.is_secret_variable(target.id):
            return

        if len(value.value.strip()) < 8:
            return

        if self.is_placeholder(value.value):
            return

        self.add_finding(
            "SCG006",
            "Hardcoded Secret",
            "HIGH",
            target,
            f"Variable '{target.id}' contains a hardcoded string that may be a secret. The value is intentionally hidden.",
            "Store secrets in environment variables or a dedicated secrets manager instead of hardcoding them."
        )

    # SCG007: Dynamic SQL Detection

    def is_dynamic_sql_query(self, node):
        sql_keywords = (
            "SELECT", "INSERT", "UPDATE",
            "DELETE", "DROP", "ALTER"
        )

        query_text = ""
        has_dynamic_part = False

        # Detect f-strings containing variables
        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    query_text += value.value

                elif isinstance(value, ast.FormattedValue):
                    has_dynamic_part = True

        # Detect string concatenation
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            for part in (node.left, node.right):
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    query_text += part.value
                else:
                    has_dynamic_part = True

        # Detect .format() with formatting arguments
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "format":
                if isinstance(node.func.value, ast.Constant):
                    if isinstance(node.func.value.value, str):
                        query_text = node.func.value.value
                        has_dynamic_part = bool(node.args or node.keywords)

        return (
            bool(query_text)
            and has_dynamic_part
            and any(keyword in query_text.upper() for keyword in sql_keywords)
        )

    # Assignment Detection

    def visit_Assign(self, node):
        for target in node.targets:
            self.check_hardcoded_secret(target, node.value)

            if (
                self.is_rule_enabled("SCG007")
                and isinstance(target, ast.Name)
                and self.is_dynamic_sql_query(node.value)
            ):
                self.dynamic_sql_vars.add(target.id)

        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        self.check_hardcoded_secret(node.target, node.value)

        if (
            self.is_rule_enabled("SCG007")
            and isinstance(node.target, ast.Name)
            and self.is_dynamic_sql_query(node.value)
        ):
            self.dynamic_sql_vars.add(node.target.id)

        self.generic_visit(node)

    # Security Rule Detection

    def visit_Call(self, node):
        function_name = self.get_call_name(node.func)

        # SCG007: Potential SQL Injection
        if self.is_rule_enabled("SCG007") and (
            function_name.endswith(".execute")
            or function_name == "execute"
        ) and node.args:

            query_argument = node.args[0]

            if (
                self.is_dynamic_sql_query(query_argument)
                or (
                    isinstance(query_argument, ast.Name)
                    and query_argument.id in self.dynamic_sql_vars
                )
            ):
                self.add_finding(
                    "SCG007",
                    "Potential SQL Injection",
                    "HIGH",
                    node,
                    "SQL query construction may include dynamically inserted input.",
                    "Use parameterized SQL queries instead of dynamically constructing query strings."
                )

        # SCG001: eval()
        if self.is_rule_enabled("SCG001") and function_name == "eval":
            self.add_finding(
                "SCG001",
                "Dynamic Code Execution",
                "HIGH",
                node,
                "eval() can execute dynamically supplied Python expressions.",
                "Avoid eval(). Use safer alternatives such as ast.literal_eval() when appropriate."
            )

        # SCG002: exec()
        elif self.is_rule_enabled("SCG002") and function_name == "exec":
            self.add_finding(
                "SCG002",
                "Dynamic Code Execution",
                "HIGH",
                node,
                "exec() can execute dynamically supplied Python code.",
                "Avoid exec() and use explicitly defined functions instead."
            )

        # SCG003: Unsafe Deserialization
        elif self.is_rule_enabled("SCG003") and function_name in (
            "pickle.load", "pickle.loads"
        ):
            self.add_finding(
                "SCG003",
                "Unsafe Deserialization",
                "HIGH",
                node,
                "Untrusted pickle data can execute code during deserialization.",
                "Avoid loading pickle data from untrusted sources."
            )

        # SCG004: Weak Hashing
        elif self.is_rule_enabled("SCG004") and function_name in (
            "hashlib.md5", "hashlib.sha1"
        ):
            self.add_finding(
                "SCG004",
                "Weak Hashing Algorithm",
                "MEDIUM",
                node,
                "MD5 and SHA-1 are unsuitable for security-sensitive hashing.",
                "Use SHA-256 or a suitable password hashing algorithm."
            )

        # SCG005: Unsafe Shell Execution
        elif self.is_rule_enabled("SCG005") and function_name in (
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_call",
            "subprocess.check_output"
        ):
            for keyword in node.keywords:
                if (
                    keyword.arg == "shell"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is True
                ):
                    self.add_finding(
                        "SCG005",
                        "Unsafe Shell Execution",
                        "HIGH",
                        node,
                        "Shell execution can introduce command injection risks.",
                        "Avoid shell=True and pass commands as argument lists."
                    )
                    break

        self.generic_visit(node)


def scan_python_code(source_code: str, enabled_rules=None):
    try:
        syntax_tree = ast.parse(source_code)

    except SyntaxError as error:
        raise ValueError(
            f"Invalid Python syntax at line {error.lineno}: {error.msg}"
        ) from error

    scanner = SecurityScanner(enabled_rules=enabled_rules)
    scanner.visit(syntax_tree)

    return sorted(
        scanner.findings,
        key=lambda finding: finding["line"]
    )
