from firecracker.llm import extract_json_object
from firecracker.burp import _parse_http_history_item


def test_extract_json_object_handles_fences_and_chatter():
    from firecracker.llm import AgentAction

    text = 'Sure! Here is the next action:\n```json\n{"thought":"visit docs","action":"navigate","url":"http://127.0.0.1:8000/docs"}\n```\nDone.'
    obj = extract_json_object(text)
    assert obj is not None
    assert obj["action"] == "navigate"
    assert obj["url"] == "http://127.0.0.1:8000/docs"

    click_act = AgentAction.model_validate(
        {"thought": "open menu", "action": "click", "target": "e12", "description": "Docs"}
    )
    assert click_act.action == "click"
    assert click_act.target == "e12"
    hover_act = AgentAction.model_validate(
        {"thought": "inspect dropdown", "action": "hover", "target": "e5", "description": "Menu"}
    )
    assert hover_act.action == "hover"
    assert AgentAction.model_validate({"thought": "return", "action": "go_back"}).action == "go_back"


def test_parse_burp_history_item():
    raw = {
        "request": "GET /hello?a=1 HTTP/1.1\r\nHost: 127.0.0.1:5000\r\n\r\n",
        "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<h1>Hi</h1>",
    }
    entry = _parse_http_history_item(raw)
    assert entry is not None
    assert entry.method == "GET"
    assert entry.host == "127.0.0.1"
    assert entry.port == 5000
    assert entry.status_code == 200
    assert entry.content_type == "text/html"
