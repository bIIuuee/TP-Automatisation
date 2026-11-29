"""Tests unitaires : python3 -m unittest discover -s tests -v  (depuis la racine du projet)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aggregator import deduplicate, group_by_ip_and_period
from alert_parser import extract_fields, parse_timestamp
from enricher import enrich_mock, ip_scope


def alert(ts, rid="5710", ip="203.0.113.5", host="h1", log=None, level=5,
          desc="sshd: Attempt to login using a non-existent user", user="root", loc="journald"):
    return {
        "timestamp": ts, "id": ts + rid, "location": loc, "full_log": log,
        "rule": {"id": rid, "level": level, "description": desc},
        "agent": {"id": "002", "name": host, "ip": "10.0.0.2"},
        "data": {"srcip": ip, "srcuser": user, "srcport": "4000"},
    }


class TestTimestamp(unittest.TestCase):
    def test_formats(self):
        for s in ["2026-11-24T09:26:58.105+0000", "2026-11-24T09:26:58.105Z",
                  "2026-11-24T09:26:58+00:00", "2026-11-24T09:26:58.1+0000"]:
            self.assertIsNotNone(parse_timestamp(s), s)

    def test_invalid(self):
        self.assertIsNone(parse_timestamp("n'importe quoi"))
        self.assertIsNone(parse_timestamp(None))


class TestExtract(unittest.TestCase):
    def test_champs_manquants(self):
        ev = extract_fields({})  # alerte vide : ne doit pas lever d'exception
        self.assertIsNone(ev["src_ip"])
        self.assertIsNone(ev["rule_id"])

    def test_outcome(self):
        ok = extract_fields(alert("2026-11-24T10:00:00.000+0000", "5715", desc="sshd: authentication success."))
        self.assertEqual(ok["outcome"], "success")


class TestWindowsIp(unittest.TestCase):
    def test_ip_windows_eventdata(self):
        a = alert("2026-11-24T10:00:00.000+0000", "60104", desc="Windows logon failed.")
        a["data"] = {"win": {"eventdata": {"ipAddress": "45.33.32.156", "targetUserName": "svc_backup"}}}
        ev = extract_fields(a)
        self.assertEqual((ev["src_ip"], ev["src_user"]), ("45.33.32.156", "svc_backup"))

    def test_ip_invalide_ignoree(self):
        for bad in ["-", "::1", "127.0.0.1", "", "pas-une-ip"]:
            a = alert("2026-11-24T10:00:00.000+0000")
            a["data"] = {"win": {"eventdata": {"ipAddress": bad}}}
            self.assertIsNone(extract_fields(a)["src_ip"], bad)

    def test_pare_feu_autorise_est_neutre(self):
        ev = extract_fields(alert("2026-11-24T10:00:00.000+0000", "4100", desc="Firewall: connection allowed."))
        self.assertEqual(ev["outcome"], "allowed")

    def test_allowed_ni_echec_ni_succes_dans_l_agregation(self):
        evs = [extract_fields(alert("2026-11-24T10:00:00.000+0000", "4100", desc="Firewall: connection allowed.", log="x[1]: a")),
               extract_fields(alert("2026-11-24T10:01:00.000+0000", "5710", log="sshd[2]: b"))]
        g = group_by_ip_and_period(evs)[0]
        self.assertEqual((g["count"], g["fail_count"], g["success_count"], g["allowed_count"]), (2, 1, 0, 1))


class TestScope(unittest.TestCase):
    def test_scope(self):
        self.assertEqual(ip_scope("192.168.21.133"), "internal")
        self.assertEqual(ip_scope("198.51.100.23"), "documentation")
        self.assertEqual(ip_scope("45.33.32.156"), "external")


class TestAggregation(unittest.TestCase):
    def test_dedup_journald_auth_log(self):
        msg = "sshd[10]: Invalid user test from 1.2.3.4 port 44270"
        a = alert("2026-11-24T10:00:00.100+0000", log="Nov 24 10:00:00 ubuntu " + msg)
        b = alert("2026-11-24T10:00:00.200+0000", log="2026-11-24T10:00:00.1+00:00 ubuntu " + msg, loc="/var/log/auth.log")
        evs = [extract_fields(a), extract_fields(b)]
        uniq, removed = deduplicate(evs)
        self.assertEqual((len(uniq), removed), (1, 1))

    def test_comptage_et_fenetres(self):
        evs = [extract_fields(alert(f"2026-11-24T10:0{i}:00.000+0000", log=f"sshd[{i}]: x {i}")) for i in range(5)]
        evs.append(extract_fields(alert("2026-11-24T11:30:00.000+0000", log="sshd[99]: y")))
        s = group_by_ip_and_period(evs, 60)
        self.assertEqual([g["count"] for g in s], [5, 1])
        self.assertEqual(len(group_by_ip_and_period(evs, 180)), 1)  # fenêtre > 60 min

    def test_succes_non_compte_comme_echec(self):
        evs = [extract_fields(alert("2026-11-24T10:00:00.000+0000", "5715", desc="sshd: authentication success.", log="sshd[1]: Accepted"))]
        g = group_by_ip_and_period(evs)[0]
        self.assertEqual((g["fail_count"], g["success_count"]), (0, 1))

    def test_enrichissement(self):
        evs = [extract_fields(alert(f"2026-11-24T10:0{i}:00.000+0000", log=f"sshd[{i}]: x")) for i in range(6)]
        item = enrich_mock(group_by_ip_and_period(evs))[0]
        self.assertEqual(item["reputation"], "suspicious")
        self.assertTrue(item["requires_human_review"])


if __name__ == "__main__":
    unittest.main()
