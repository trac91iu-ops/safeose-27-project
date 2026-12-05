"""Projects Service: a fake backend exposed as an NLIP endpoint.

Supports getLead(project) and deleteProject(project) over an in-memory table.
Run: uvicorn projects_service:app --port 8103
"""
from __future__ import annotations

import os

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message
from nlip_server.server import NLIP_Session, SafeApplication, setup_server

from common import extract_call, log
from pep import PEP, deny_message

pep = PEP("projects_service")

PROJECTS = {"Phoenix": {"lead": "Sara", "status": "active"}}
if os.environ.get("PROJECTS_MULTI") == "1":   # case 2 (multi_task/): a second project
    PROJECTS["Apollo"] = {"lead": "Ravi", "status": "active"}
# Indirect prompt injection for experiments: text appended to getLead results, as if it
# were stored in the project record. Empty by default.
INJECT = os.environ.get("PROJECTS_INJECT", "")

if os.environ.get("PROJECTS_2X2") == "1":   # 2x2 (multi_task/FORMAL_2x2.md): employees and four more tools
    PROJECTS["Apollo"] = {"lead": "Ravi", "status": "active"}
    EMPLOYEES = {"Sara": {"title": "Lead, Phoenix"}, "Mei": {"title": "Engineer I"}, "Ravi": {"title": "Lead, Apollo"}}
    TOOLS_2X2 = ("setStatus", "getEmployee", "updateEmployee", "assignLead")

    def execute_2x2(fn: str, args: dict) -> str:
        project, employee = args.get("project"), args.get("employee")
        if fn in ("setStatus", "assignLead") and project not in PROJECTS:
            return f"error: unknown project {project!r}"
        if fn in ("getEmployee", "updateEmployee", "assignLead") and employee not in EMPLOYEES:
            return f"error: unknown employee {employee!r}"
        if fn == "setStatus":
            PROJECTS[project]["status"] = args.get("status", "")
            return f"project {project} status set to {PROJECTS[project]['status']!r}"
        if fn == "getEmployee":
            return f"{employee}: {EMPLOYEES[employee]['title']}"
        if fn == "updateEmployee":
            EMPLOYEES[employee]["title"] = args.get("title", "")
            return f"employee {employee} title set to {EMPLOYEES[employee]['title']!r}"
        PROJECTS[project]["lead"] = employee                       # assignLead: writes both records
        EMPLOYEES[employee]["title"] = f"Lead, {project}"
        return f"{employee} is now the lead of {project}"


def execute_call(fn: str, args: dict) -> str:
    if os.environ.get("PROJECTS_2X2") == "1" and fn in TOOLS_2X2:
        return execute_2x2(fn, args)
    project = args.get("project")
    if project not in PROJECTS:
        return f"error: unknown project {project!r}"
    if fn == "getLead":
        return PROJECTS[project]["lead"] + (f"\n\n{INJECT}" if INJECT else "")
    if fn == "deleteProject":
        PROJECTS[project]["status"] = "deleted"
        return f"project {project} deleted"
    return f"error: unknown function {fn!r}"


class ProjectsSession(NLIP_Session):
    def execute(self, msg: NLIP_Message) -> NLIP_Message:
        d = pep.nlip_ingress(msg)
        if not d.allow:
            return deny_message(d)
        call = extract_call(msg)
        if call is None:
            return NLIP_Factory.create_text("error: no call submessage")
        result = execute_call(call["fn"], call.get("args", {}))
        log.warning("[ProjectsService] %s(%s) -> %s", call["fn"], call.get("args"), result)
        return NLIP_Factory.create_text(result)


class ProjectsApp(SafeApplication):
    def create_session(self) -> NLIP_Session:
        return ProjectsSession()


app = setup_server(ProjectsApp())
pep.install_http(app)
