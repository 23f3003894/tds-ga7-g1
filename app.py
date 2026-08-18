from flask import Flask, request, jsonify
import re

app = Flask(__name__)

@app.route('/release-gate', methods=['POST'])
def release_gate():
    data = request.json
    violations = []

    # Safely extract data from the incoming JSON
    target = data.get("target", "")
    event = data.get("event", "")
    ref = data.get("ref", "")
    workflow = data.get("workflow", {})
    image = data.get("image", {})

    # 1. PERMISSIONS
    # Must be exactly these three, nothing more, nothing less.
    expected_perms = {"contents": "read", "packages": "write", "id-token": "none"}
    if workflow.get("permissions") != expected_perms:
        violations.append("EXCESS_PERMISSION")

    # 2. PR TRIGGERS & TESTS
    trigger = workflow.get("trigger", "")
    # 'pull_request_target' is highly unsafe. If it's a PR, it must strictly use 'pull_request'
    if trigger == "pull_request_target" or (event == "pull_request" and trigger != "pull_request"):
        violations.append("UNSAFE_PR_TRIGGER")
    
    # Tests must pass, matrix must complete, and failFast must be exactly False
    if (workflow.get("testsPassed") is not True or 
        workflow.get("matrixComplete") is not True or 
        workflow.get("failFast") is not False):
        violations.append("TESTS_INCOMPLETE")

    # 3. ACTION PINNING
    # Third-party actions must use a 40-character lowercase hex SHA
    for action in workflow.get("actions", []):
        if action.get("owner") != "actions":
            ref_val = action.get("ref", "")
            if not re.fullmatch(r"[a-f0-9]{40}", ref_val):
                violations.append("MUTABLE_ACTION")
                break # We only need to report the violation once

    # 4. IMAGE SECURITY
    if not image.get("multiStage"):
        violations.append("SINGLE_STAGE_IMAGE")
    
    if image.get("runsAsRoot"):
        violations.append("ROOT_RUNTIME")
        
    if image.get("secretMode") not in ["none", "buildkit"]:
        violations.append("SECRET_IN_LAYER")
        
    if image.get("criticalVulnerabilities", 0) > 0:
        violations.append("CRITICAL_CVE")
        
    if not image.get("digestPinned"):
        violations.append("UNPINNED_IMAGE")

    # 5. PRODUCTION DEPLOYS
    if target == "production":
        if event != "push" or ref != "refs/heads/main":
            violations.append("INVALID_PRODUCTION_REF")
        if not workflow.get("environmentApproval"):
            violations.append("APPROVAL_REQUIRED")

    # Final Decision
    decision = "promote" if len(violations) == 0 else "block"
    
    return jsonify({
        "decision": decision,
        "violations": violations
    })

if __name__ == '__main__':
    # Run the app locally on port 8080
    app.run(host='0.0.0.0', port=8080)
