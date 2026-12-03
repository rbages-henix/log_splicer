"""Tests : python -m unittest discover -s tests -v   (depuis la racine du projet)"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logsplicer.analyzer import Analyzer, detect_periodic, load_rules, norm   # noqa: E402
from logsplicer.parser import iter_events, ParseStats                         # noqa: E402
from logsplicer.report import render_html                                     # noqa: E402


def line(ts, level, thread, logger, msg, mdc=""):
    return f"[26-12-02 {ts}] SquashTM - 1  {level:>5} [{thread}] [{mdc}] --- {logger}: {msg}"


TRACE_UNKNOWN = ("java.lang.RuntimeException: java.net.UnknownHostException: jira.example.org\n"
                 "\tat org.squashtest.tm.Foo.bar(Foo.java:10)\n"
                 "Caused by: java.net.UnknownHostException: jira.example.org\n"
                 "\tat java.base/java.net.InetAddress.getAllByName(Unknown Source)\n"
                 "\t... 5 more")


def analyze(text, encoding="utf-8", **kw):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.log")
        with open(p, "wb") as f:
            f.write(text.encode(encoding))
        an = Analyzer(load_rules())
        st = ParseStats()
        for ev in iter_events([p], stats=st, **kw):
            an.feed(ev)
        return an.result({"files": st.files, "lines": 0}), st


class Tests(unittest.TestCase):
    def test_parse_multiline_event(self):
        res, st = analyze("\n".join([
            line("10:00:00.000", "ERROR", "t1", "a.B", "boom"), TRACE_UNKNOWN,
            line("10:00:01.000", "INFO", "t1", "a.B", "after")]))
        self.assertEqual(res["meta"]["events"], 2)
        self.assertEqual(st.files[0]["format"], "squash")

    def test_error_chain_on_same_thread_is_one_incident(self):
        text = "\n".join([
            line("10:00:00.000", "ERROR", "t1", "a.Service", "Error while syncing", "ServletWebRequest: uri=/x;user=bob"), TRACE_UNKNOWN,
            line("10:00:00.005", "ERROR", "t1", "a.Handler", "An exception occurred"), TRACE_UNKNOWN,
            line("10:00:00.010", "ERROR", "t1", "[dispatcherServlet]", "Servlet.service() threw exception"), TRACE_UNKNOWN])
        res, _ = analyze(text)
        self.assertEqual(len(res["groups"]), 1)
        g = res["groups"][0]
        self.assertEqual((g["count"], g["events"]), (1, 3))
        self.assertIn("UnknownHostException", g["title"])
        self.assertIn("DNS / hôte introuvable", g["tags"])
        self.assertEqual(g["users"][0][0], "bob")
        self.assertEqual(len(res["stacks"]), 1)                       # pile dédupliquée

    def test_different_causes_are_split_and_same_cause_merged_across_threads(self):
        text = "\n".join([
            line("10:00:00.000", "ERROR", "t1", "a.S", "Sync failed. Error: java.net.UnknownHostException: h1: Try again"),
            line("10:00:00.100", "ERROR", "t1", "a.S", "Sync failed. Error: java.net.SocketTimeoutException: 20,000 ms"),
            line("10:05:00.000", "ERROR", "t2", "a.S", "Sync failed. Error: java.net.UnknownHostException: h1")])
        res, _ = analyze(text)
        counts = sorted((g["count"] for g in res["groups"]))
        self.assertEqual(counts, [1, 2])                              # UnknownHost(h1) x2, SocketTimeout x1

    def test_warn_burst_after_error_is_not_swallowed(self):
        rows = [line("10:00:00.000", "ERROR", "t1", "a.S", "failure", ""), TRACE_UNKNOWN]
        rows += [line(f"10:00:00.{i:03d}", "WARN", "t1", "a.W", f"Multiple things RBA-{i}") for i in range(1, 9)]
        res, _ = analyze("\n".join(rows))
        warn = [g for g in res["groups"] if g["level"] == "WARN"]
        self.assertEqual(sum(g["count"] for g in warn), 8)

    def test_noise_rules_and_info(self):
        text = "\n".join([
            line("10:00:00.000", "INFO", "main", "a.B", "hello 1"), line("10:00:01.000", "INFO", "main", "a.B", "hello 2"),
            line("10:00:02.000", "WARN", "t9", "org.squashtest.tm.web.backend.controller.ping.SessionPingController", "Ping session")])
        res, _ = analyze(text)
        self.assertEqual(res["groups"], [])
        self.assertEqual(sum(n["count"] for n in res["noise"]), 3)
        self.assertEqual(len(res["noise"]), 2)                        # "hello N" regroupé + ping

    def test_runs_and_phase(self):
        text = "\n".join([
            line("10:00:00.000", "INFO", "main", "o.SquashTm", "Starting SquashTm using Java 25.0.2 with PID 1"),
            line("10:00:05.000", "ERROR", "main", "a.B", "boot failure"),
            line("10:01:00.000", "INFO", "main", "o.SquashTm", "Started SquashTm in 60.5 seconds (process running for 61)"),
            line("10:02:00.000", "ERROR", "t1", "a.B", "runtime failure")])
        res, _ = analyze(text)
        self.assertEqual(len(res["runs"]), 1)
        self.assertEqual(res["runs"][0]["secs"], 60.5)
        phases = {g["title"]: g["incidents"][0]["ph"] for g in res["groups"]}
        self.assertEqual(phases, {"boot failure": "boot", "runtime failure": "run"})

    def test_thread_history_and_request_start(self):
        mdc = "ServletWebRequest: uri=/squash/ai;client=1.2.3.4;session=S1;user=bob"
        other = "ServletWebRequest: uri=/squash/ping;client=1.2.3.4;session=S1;user=bob"
        text = "\n".join([
            line("09:30:00.000", "INFO", "exec-2", "a.Ping", "older request", other),
            line("09:41:54.000", "INFO", "exec-2", "a.Ai", "Generating test case", mdc),
            line("09:41:55.000", "INFO", "exec-2", "a.Ai", "Calling model", mdc),
            line("09:42:54.441", "ERROR", "exec-2", "a.Ai", "An error occurred while sending request", mdc),
            "dev.x.TimeoutException: request timed out", "\tat org.squashtest.tm.Ai.call(Ai.java:1)"])
        res, _ = analyze(text)
        inc = res["groups"][0]["incidents"][0]
        self.assertEqual([c["m"] for c in inc["before"]], ["older request", "Generating test case", "Calling model"])
        self.assertEqual(inc["req"]["t"] - 0, inc["before"][1]["t"])            # 1re trace de CETTE requête, pas du ping
        self.assertEqual(inc["t"] - inc["req"]["t"], 60441)
        self.assertEqual(res["groups"][0]["req"], [60441, 60441, 1])

    def test_cp1252_file(self):
        res, st = analyze(line("10:00:00.000", "ERROR", "t1", "a.B", "régénéré échec"), encoding="cp1252")
        self.assertEqual(st.files[0]["encoding"], "cp1252")
        self.assertIn("régénéré", res["groups"][0]["title"])

    def test_since_filter(self):
        from logsplicer.parser import parse_time_arg
        text = "\n".join([line("10:00:00.000", "ERROR", "t1", "a.B", "early"), line("11:00:00.000", "ERROR", "t1", "a.B", "late")])
        res, _ = analyze(text, since=parse_time_arg("2026-12-02 10:30"))
        self.assertEqual([g["title"] for g in res["groups"]], ["late"])

    def test_normalization_and_periodicity(self):
        self.assertEqual(norm("issue RBA-10 on server 12, reqs : 45,22,11 id A25BDB8712CA1623BBBF4190D537F169"),
                         "issue RBA-N on server N, reqs : <nums> id <id>")
        self.assertEqual(norm("HHH160133 kept"), "HHH160133 kept")
        base = 1_000_000
        self.assertEqual(detect_periodic([base + i * 30000 + (i % 3) * 20 for i in range(10)])["every_s"], 30.0)
        self.assertIsNone(detect_periodic([base + i * i * 7919 for i in range(10)]))

    def test_report_is_valid_and_escapes_script_end(self):
        res, _ = analyze(line("10:00:00.000", "ERROR", "t1", "a.B", "</script><!-- x"))
        html = render_html(res)
        self.assertNotIn("</script><!--", html)
        self.assertIn("application/json", html)


if __name__ == "__main__":
    unittest.main()
