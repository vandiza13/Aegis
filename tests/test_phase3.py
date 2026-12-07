#!/usr/bin/env python3
"""Phase 3 regression tests: Active Response (manual ban/unban, fleet whitelist,
self-lockout & CIDR guards, remote pull-command queue isolation, agent executor
validation, and immutable SOC audit log)."""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="aegis-p3-")
os.environ["F2B_DB"] = os.path.join(WORK, "data", "p3.db")
os.environ["F2B_MMDB"] = os.path.join(WORK, "missing.mmdb")
os.environ["F2B_ASN_MMDB"] = os.path.join(WORK, "missing-asn.mmdb")
os.environ["F2B_LOG"] = os.path.join(WORK, "missing.log")
os.environ["F2B_NODE"] = "central"
os.environ["F2B_INGEST_KEYS"] = "edge-01:key-e1,edge-02:key-e2"
os.environ["F2B_AUTH_USER"] = "soc"
os.environ["F2B_AUTH_PASSWORD"] = "StrongPhase3Pass#2026"
os.environ["F2B_SESSION_SECRET"] = "test-session-secret-phase3"
os.environ.pop("F2B_ACTIVE_RESPONSE", None)
os.environ.pop("F2B_ACTIVE_RESPONSE_DRY_RUN", None)
sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient  # noqa: E402

import agent  # noqa: E402
import f2b_actions  # noqa: E402
import f2b_core  # noqa: E402
from app import app  # noqa: E402


def check(label, cond, extra=""):
    print(("  PASS  " if cond else "  FAIL  ") + label + (("  " + str(extra)) if extra else ""))
    return cond


# Mock fail2ban-client calls for deterministic testing without system fail2ban
central_calls = []


def fake_central_exec(args):
    central_calls.append(list(args))
    return True, "ok: " + " ".join(args)


f2b_actions._exec_f2b = fake_central_exec

agent_calls = []


def fake_agent_exec(args):
    agent_calls.append(list(args))
    return True, "agent-ok: " + " ".join(args)


agent._run_f2b = fake_agent_exec

ok = True

with TestClient(app) as cl:
    # 1. Unauthenticated request blocked
    r = cl.post("/api/actions/ban", json={"ip": "198.51.100.77", "node": "central"})
    ok &= check("unauthenticated ban blocked -> 401", r.status_code == 401, r.status_code)

    # Register remote nodes so fleet fan-out includes them
    cl.post("/api/ingest/status", headers={"X-API-Key": "key-e1"},
            json={"node": "edge-01", "host": "edge-01.test", "jail_list": ["sshd"], "jails": []})
    cl.post("/api/ingest/status", headers={"X-API-Key": "key-e2"},
            json={"node": "edge-02", "host": "edge-02.test", "jail_list": ["sshd"], "jails": []})

    # Login as operator
    lr = cl.post("/api/auth/login", json={"username": "soc", "password": "StrongPhase3Pass#2026"})
    ok &= check("operator login succeeds", lr.status_code == 200, lr.status_code)

    # 2. Config check + read-only toggle F2B_ACTIVE_RESPONSE=0
    cfg = cl.get("/api/actions/config").json()
    ok &= check("active response auto-enabled when login active", cfg.get("enabled") is True, cfg)
    os.environ["F2B_ACTIVE_RESPONSE"] = "0"
    r_ro = cl.post("/api/actions/ban", json={"ip": "198.51.100.77", "node": "central"})
    ok &= check("F2B_ACTIVE_RESPONSE=0 blocks mutations -> 403", r_ro.status_code == 403, r_ro.status_code)
    os.environ.pop("F2B_ACTIVE_RESPONSE", None)

    # 3. Validation & self-lockout protection
    ok &= check("invalid IP injection rejected -> 400",
                cl.post("/api/actions/ban", json={"ip": "1.2.3.4; id", "node": "central"}).status_code == 400)
    ok &= check("invalid jail injection rejected -> 400",
                cl.post("/api/actions/ban", json={"ip": "198.51.100.77", "node": "central", "jail": "sshd;id"}).status_code == 400)
    ok &= check("loopback IPv4 ban rejected -> 409",
                cl.post("/api/actions/ban", json={"ip": "127.0.0.1", "node": "central"}).status_code == 409)
    ok &= check("loopback IPv6 ban rejected -> 409",
                cl.post("/api/actions/ban", json={"ip": "::1", "node": "central"}).status_code == 409)
    ok &= check("wildcard IPv4 CIDR whitelist rejected -> 400",
                cl.post("/api/whitelist", json={"cidr": "0.0.0.0/0", "note": "bad"}).status_code == 400)
    ok &= check("wildcard IPv6 CIDR whitelist rejected -> 400",
                cl.post("/api/whitelist", json={"cidr": "::/0", "note": "bad"}).status_code == 400)

    # 4. Local manual ban executes immediately & updates banned ledger + audit log
    central_calls.clear()
    rb = cl.post("/api/actions/ban", json={
        "ip": "198.51.100.77", "node": "central", "jail": "sshd", "reason": "SSH spray"
    })
    ok &= check("local ban returns 200 & status=done",
                rb.status_code == 200 and rb.json()["commands"][0]["status"] == "done", rb.json())
    ok &= check("local fail2ban-client called with exact safe argv",
                central_calls == [["set", "sshd", "banip", "198.51.100.77"]], central_calls)
    banned_ips = {(b["node"], b["ip"]) for b in cl.get("/api/banned").json()["banned"]}
    ok &= check("local ban reflected immediately in /api/banned",
                ("central", "198.51.100.77") in banned_ips, banned_ips)

    # 5. Remote manual ban enqueues pending command & enforces strict per-node isolation
    rr = cl.post("/api/actions/ban", json={
        "ip": "203.0.113.88", "node": "edge-01", "jail": "nginx", "reason": "WAF flood"
    })
    cmd = rr.json()["commands"][0]
    ok &= check("remote ban enqueues pending command",
                rr.status_code == 200 and cmd["status"] == "pending" and cmd["node"] == "edge-01", cmd)

    # Foreign node edge-02 must NOT receive edge-01's command and cannot ack it
    p_e2 = cl.get("/api/ingest/commands", headers={"X-API-Key": "key-e2"}).json()
    ok &= check("edge-02 receives 0 commands for edge-01", len(p_e2["commands"]) == 0, p_e2)
    ack_bad = cl.post(f"/api/ingest/commands/{cmd['id']}/result",
                      headers={"X-API-Key": "key-e2"}, json={"ok": True, "output": "spoof"})
    ok &= check("edge-02 cannot ack edge-01 command -> 403", ack_bad.status_code == 403, ack_bad.status_code)

    # Correct node edge-01 pulls command, executes via agent.execute_command, and acks
    p_e1 = cl.get("/api/ingest/commands", headers={"X-API-Key": "key-e1"}).json()
    ok &= check("edge-01 pulls its pending command",
                len(p_e1["commands"]) == 1 and p_e1["commands"][0]["id"] == cmd["id"], p_e1)
    # Pulling again immediately returns empty because command is now 'running'
    p_e1_again = cl.get("/api/ingest/commands", headers={"X-API-Key": "key-e1"}).json()
    ok &= check("claimed command not double-delivered while running", len(p_e1_again["commands"]) == 0)

    agent_calls.clear()
    a_ok, a_out = agent.execute_command(p_e1["commands"][0], ["sshd", "nginx"])
    ok &= check("agent.execute_command runs safe argv for remote ban",
                a_ok is True and agent_calls == [["set", "nginx", "banip", "203.0.113.88"]], (a_ok, agent_calls))
    ack_ok = cl.post(f"/api/ingest/commands/{cmd['id']}/result",
                     headers={"X-API-Key": "key-e1"}, json={"ok": a_ok, "output": a_out})
    ok &= check("edge-01 ack marks command done",
                ack_ok.status_code == 200 and ack_ok.json()["status"] == "done", ack_ok.json())
    banned_ips2 = {(b["node"], b["ip"]) for b in cl.get("/api/banned").json()["banned"]}
    ok &= check("acked remote ban updates /api/banned for edge-01",
                ("edge-01", "203.0.113.88") in banned_ips2, banned_ips2)

    # Agent defense-in-depth validation tests
    ok &= check("agent rejects bad action", agent.execute_command({"action": "shell", "target": "1.1.1.1"}, ["sshd"])[0] is False)
    ok &= check("agent rejects wildcard CIDR", agent.execute_command({"action": "whitelist_add", "target": "0.0.0.0/0"}, ["sshd"])[0] is False)
    ok &= check("agent rejects loopback ban", agent.execute_command({"action": "ban", "target": "127.0.0.1"}, ["sshd"])[0] is False)
    ok &= check("agent rejects bad jail name", agent.execute_command({"action": "ban", "target": "1.1.1.1", "jail": "sshd;id"}, ["sshd"])[0] is False)

    # 6. Whitelist protection prevents banning covered subnet & unbans on remove/add
    wl_r = cl.post("/api/whitelist", json={"cidr": "198.51.100.0/24", "note": "Office VPN"})
    ok &= check("POST /api/whitelist adds CIDR across fleet",
                wl_r.status_code == 200 and wl_r.json()["cidr"] == "198.51.100.0/24", wl_r.json())
    ok &= check("GET /api/whitelist lists added CIDR",
                any(w["cidr"] == "198.51.100.0/24" for w in cl.get("/api/whitelist").json()["whitelist"]))
    ban_wl = cl.post("/api/actions/ban", json={"ip": "198.51.100.55", "node": "central"})
    ok &= check("banning whitelisted subnet IP rejected -> 409", ban_wl.status_code == 409, ban_wl.status_code)

    rm_r = cl.post("/api/whitelist/remove", json={"cidr": "198.51.100.0/24"})
    ok &= check("POST /api/whitelist/remove deletes entry", rm_r.status_code == 200, rm_r.status_code)
    ban_after = cl.post("/api/actions/ban", json={"ip": "198.51.100.55", "node": "central"})
    ok &= check("ban succeeds after removing CIDR from whitelist", ban_after.status_code == 200, ban_after.status_code)

    # 7. Unban removes from banned table & audit log records full trail
    ub = cl.post("/api/actions/unban", json={"ip": "198.51.100.77", "node": "central", "reason": "False positive"})
    ok &= check("local unban returns 200 & done",
                ub.status_code == 200 and ub.json()["commands"][0]["status"] == "done", ub.json())
    banned_ips3 = {(b["node"], b["ip"]) for b in cl.get("/api/banned").json()["banned"]}
    ok &= check("unbanned IP removed from /api/banned",
                ("central", "198.51.100.77") not in banned_ips3, banned_ips3)

    audit = cl.get("/api/audit").json()["audit"]
    ok &= check("audit log captures operator actor & actions",
                len(audit) >= 6
                and any(a["actor"] == "soc" and a["action"] == "unban" and a["target"] == "198.51.100.77" for a in audit)
                and any(a["actor"] == "agent:edge-01" and a["action"] == "ban_ack" for a in audit),
                len(audit))

print()
print("RESULT:", "ALL PASS" if ok else "FAILURES PRESENT")
sys.exit(0 if ok else 1)
