import pytest
from app import app

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_perfect_payload(client):
    # A perfectly safe payload that should pass all rules
    valid_payload = {
      "target": "preview",
      "event": "push",
      "ref": "refs/heads/feature-branch",
      "workflow": {
        "trigger": "push",
        "permissions": {"contents":"read", "packages":"write", "id-token":"none"},
        "testsPassed": True,
        "matrixComplete": True,
        "failFast": False,
        "actions": [{"owner":"actions", "name":"checkout", "ref":"v4"}]
      },
      "image": {
        "multiStage": True,
        "runsAsRoot": False,
        "secretMode": "buildkit",
        "criticalVulnerabilities": 0,
        "digestPinned": True
      }
    }
    response = client.post('/release-gate', json=valid_payload)
    data = response.get_json()
    
    assert data["decision"] == "promote"
    assert len(data["violations"]) == 0
