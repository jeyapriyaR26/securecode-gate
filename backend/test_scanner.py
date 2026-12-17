
from scanner import scan_python_code

sample_code = '''
# eval(fake_input) - should NOT trigger a finding.

user_input = input("Enter expression: ")
result = eval(user_input)

import pickle
data = pickle.loads(untrusted_data)

import hashlib
password_hash = hashlib.md5(password.encode())

import subprocess
exec("print('test')")
subprocess.run("echo hello", shell=True)
password = "MySecretPassword123"
api_key = "sk_example123456789"

# SQL injection test cases

query1 = f"SELECT * FROM users WHERE name = '{username}'"
cursor.execute(query1)

query2 = "SELECT * FROM users WHERE id = " + user_id
cursor.execute(query2)

# Safe parameterized query
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

'''


findings = scan_python_code(sample_code)
print("Sample code length:", len(sample_code))
print("Sample code preview:", repr(sample_code[:200]))
print("Total findings:", len(findings))
expected_rules = {
    "SCG001", "SCG002", "SCG003",
    "SCG004", "SCG005", "SCG006", "SCG007"
}

detected_rules = {finding["rule_id"] for finding in findings}
print("Detected rules:", sorted(detected_rules))
assert expected_rules.issubset(detected_rules), "One or more security rules did not trigger"

assert sum(f["rule_id"] == "SCG006" for f in findings) == 2, "Hardcoded secret detection failed"

assert sum(f["rule_id"] == "SCG007" for f in findings) == 2, "SQL injection detection failed"

serialized_findings = str(findings)
assert "MySecretPassword123" not in serialized_findings, "Password leaked into findings"
assert "sk_example123456789" not in serialized_findings, "API key leaked into findings"

print("All automated checks passed!")

print("\nSECURECODE GATE - AST SCAN RESULTS")
print("--------------------------------")

for finding in findings:
    print(f"Rule: {finding['rule_id']}")
    print(f"Issue: {finding['name']}")
    print(f"Severity: {finding['severity']}")
    print(f"Line: {finding['line']}")
    print(f"Description: {finding['description']}")
    print(f"Recommendation: {finding['recommendation']}")
    print("--------------------------------")

print(f"Total findings: {len(findings)}")


# Additional input validation tests

# Test 1: Invalid Python syntax
try:
    scan_python_code("def broken(:")
    assert False, "Invalid Python syntax was not rejected"
except ValueError:
    print("Invalid Python syntax test passed!")

# Test 2: Empty source code
empty_findings = scan_python_code("")
assert empty_findings == [], "Empty input should return no findings"

print("Empty input test passed!")
print("All scanner tests completed successfully!")
