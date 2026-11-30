import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import httpx

from supplyguard.analysis import AstScanner, EVAL, SHELL
from supplyguard.dependencies import Dependencies, declarations, normalize
from supplyguard.engine import Policy, baseline, consolidate, execute, load_policy, prioritize, scan
from supplyguard.external import Adapter
from supplyguard.inventory import inventory, MAX_FILE
from supplyguard.model import Finding, Result, Source
from supplyguard.reporting import render, sarif
from supplyguard.secrets import Secrets

DEMO = Path(__file__).resolve().parents[1] / "demo"


class RuleTests(unittest.TestCase):
    def test_labeled_ast_sites(self):
        rows = AstScanner().scan((Source("cases.py", (DEMO/"cases.py").read_text()),)).findings
        self.assertEqual([(f.line, f.rule.id) for f in rows], [(13+i, f"SG{i+1:03}") for i in range(10)])

    def test_safe_counterparts(self):
        text = """import json, yaml, hashlib, os, subprocess, tempfile, requests, ast
ast.literal_eval(value)
json.loads(value)
subprocess.run(["tool", value])
os.path.join("folder", value)
hashlib.md5(value, usedforsecurity=False)
requests.get(url, verify=True)
db.execute("select ?", [value])
tempfile.NamedTemporaryFile()
password = os.getenv("PASSWORD")
yaml.load(value, Loader=yaml.SafeLoader)
"""
        self.assertFalse(AstScanner().scan((Source("ok.py", text),)).findings)

    def test_import_alias(self):
        r = AstScanner().scan((Source("a.py", "from pickle import loads as read\nread(blob)"),))
        self.assertEqual(r.findings[0].rule.id, "SG002")

    def test_syntax_gap(self):
        self.assertEqual(AstScanner().scan((Source("a.py", "def ("),)).state, "partial")

    def test_entropy_is_contextual(self):
        x = Secrets().scan((Source("a.env", 'x=abcdefgh12345\npassword=aaaaaaaaaaaa'),))
        self.assertEqual(x.findings, [])


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.repo = self.work/"repo"
        self.repo.mkdir()
        self.state = self.work/"state"
        self.state.mkdir(mode=0o700)

    def run_scan(self, policy=None, prev=None):
        return scan(self.repo, self.state, True, False, policy or Policy(), prev)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "supplyguard", "--state", str(self.state), *map(str,args)],
                              capture_output=True, text=True, timeout=20)


class BoundaryTests(Workspace):
    def test_symlinks_and_fifo(self):
        (self.work/"hidden.py").write_text("eval(x)")
        (self.repo/"outside.py").symlink_to(self.work/"hidden.py")
        (self.repo/"dir").symlink_to(self.work)
        os.mkfifo(self.repo/"pipe.py")
        self.assertEqual(inventory(self.repo)[0], ())

    def test_unsafe_names(self):
        (self.repo/"bad\nname.py").touch()
        files, status = inventory(self.repo)
        self.assertEqual((len(files),status.state), (0, "partial"))

    def test_size_limit(self):
        (self.repo/"too.py").write_bytes(b"a"*(MAX_FILE+1))
        self.assertEqual(self.run_scan()["policy"]["exit_code"], 3)

    def test_root_symlink(self):
        link = self.work/"link"
        link.symlink_to(self.repo)
        self.assertEqual(self.cli("scan",link).returncode,2)

    def test_state_cannot_be_in_target(self):
        self.assertEqual(self.cli("--state",self.repo/"cache","scan",self.repo).returncode,2)
        self.assertFalse((self.repo/"cache").exists())

    def test_redaction_storage_metadata(self):
        value = "SyntheticOnly_1234"
        (self.repo/"case.py").write_text(f'password = "{value}"')
        (self.repo/(value+".txt")).touch()
        (self.repo/"requirements.txt").write_text(value+"==1")
        res = self.cli("scan",self.repo,"--format","json")
        self.assertEqual(res.returncode,3)
        self.assertNotIn(value,res.stdout+res.stderr)
        for file in self.state.iterdir():
            self.assertNotIn(value.encode(), file.read_bytes())


class DependencyTests(Workspace):
    def test_declaration_types(self):
        files = (Source("requirements.txt","A_B==1\na>=2\nb==3.*\n-r other.txt"),
                 Source("pyproject.toml",'[project]\ndependencies=["dep; python_version < \'3.12\'"]'),
                 Source("uv.lock",'[[package]]\nname="locked"\nversion="4"\nsource={registry="https://invalid"}'))
        r = Result("dependencies")
        rows = declarations(files,r)
        self.assertEqual([(x["name"],x["version"]) for x in rows],[("a-b","1"),("a",""),("b",""),("dep",""),("locked","4")])
        self.assertEqual(r.state,"partial")

    def lookup(self, handler, spec="foo==1", offline=False):
        return Dependencies(self.state,offline,httpx.MockTransport(handler)).scan((Source("requirements.txt",spec),))

    def test_query_and_offline_cache(self):
        def handle(req):
            self.assertEqual(json.loads(req.content), {"package":{"name":"foo","ecosystem":"PyPI"},"version":"1"})
            body = {"vulns":[{"id":"TEST-1","database_specific":{"severity":"HIGH"},
                              "severity":[{"score":"CVSS:3.1/AV:N"}]}]}
            return httpx.Response(200,stream=httpx.ByteStream(json.dumps(body).encode()))
        for offline in (False,True):
            r = self.lookup(self.fail if offline else handle, offline=offline)
            self.assertEqual(r.state,"completed")
            self.assertEqual((r.findings[0].advisory,r.findings[0].rule.severity),("TEST-1","high"))
            self.assertEqual(r.packages[0]["status"],"vulnerable")

    def test_empty_match(self):
        r = self.lookup(lambda req: httpx.Response(200,stream=httpx.ByteStream(b"{}")))
        self.assertEqual(r.packages[0]["status"], "no_match")

    def test_no_network_offline(self):
        r = self.lookup(self.fail,"foo==1\nbar>=1",True)
        self.assertEqual([p["status"] for p in r.packages],["data_unavailable","unresolved"])

    def test_rate_limit_stops_requests(self):
        calls = []
        def handle(req):
            calls.append(req)
            return httpx.Response(429)
        r = self.lookup(handle,"a==1\nb==1")
        self.assertEqual(len(calls),1)
        self.assertEqual(r.state,"partial")
        self.assertEqual([p["status"] for p in r.packages],["unchecked"]*2)

    def test_pagination_is_incomplete(self):
        with self.assertRaises(ValueError):
            normalize({"next_page_token":"more"})

    def test_bad_json(self):
        self.assertEqual(self.lookup(lambda req: httpx.Response(200,stream=httpx.ByteStream(b"?"))).state,"partial")


class EngineTests(Workspace):
    def test_merge_provenance_and_distinct(self):
        rows = [Finding("ast",EVAL,"x.py",1,4), Finding("semgrep",EVAL,"x.py",1),
                Finding("ast",SHELL,"x.py",1), Finding("ast",EVAL,"x.py",1,20)]
        out = consolidate(rows)
        self.assertEqual(len(out),3)
        self.assertEqual(out[0].provenance,["ast","semgrep"])
        self.assertEqual(len({f.fingerprint for f in out}),3)

    def test_risk_explanation(self):
        f = Finding("ast",EVAL,"x.py",1,status="new")
        prioritize(f,True)
        self.assertEqual(f.score,80)
        self.assertEqual(f.score,sum(f.factors.values()))

    def test_compare_shift_and_resolve(self):
        p = self.repo/"x.py"
        p.write_text("eval(x)\nexec(y)")
        b = baseline(self.run_scan())
        p.write_text("\n\neval(x)\n")
        r = self.run_scan(Policy(fail_new="high"),b)
        self.assertEqual(r["policy"]["exit_code"],0)
        self.assertEqual(len(r["baseline"]["resolved"]),1)
        p.write_text("eval(x)\nimport pickle\npickle.loads(y)")
        self.assertEqual(self.run_scan(Policy(fail_new="high"),b)["policy"]["exit_code"],1)

    def test_partial_is_not_resolution(self):
        p = self.repo/"x.py"
        p.write_text("eval(x)")
        b = baseline(self.run_scan())
        p.write_text("def (")
        r = self.run_scan(prev=b)
        self.assertEqual(len(r["baseline"]["unverified"]),1)
        self.assertEqual(r["policy"]["exit_code"],3)

    def test_required_coverage(self):
        (self.repo/"requirements.txt").write_text("x>=1")
        self.assertEqual(self.run_scan(Policy(required=["dependencies"]))["policy"]["exit_code"],3)

    def test_restricted_name(self):
        (self.repo/"requirements.txt").write_text("example_pkg>=1")
        self.assertEqual(self.run_scan(Policy(restricted=["Example-Pkg"]))["policy"]["exit_code"],1)

    def test_policy_requires_reason(self):
        p = self.work/"policy"
        p.write_text("suppressions: [{rule: SG001, path: x.py, reason: ''}]")
        with self.assertRaises(ValueError):
            load_policy(p)

    def test_policy_suppresses_only_matching_rule(self):
        (self.repo/"x.py").write_text("eval(x)")
        policy = Policy(fail_on="high",suppressions=[dict(path="x.py",rule="SG001",reason="Training")])
        r = self.run_scan(policy)
        self.assertEqual(r["policy"]["exit_code"],0)
        self.assertTrue(r["findings"][0]["suppressed"])

    def test_fail_secrets(self):
        (self.repo/"x.py").write_text('password="SyntheticOnly_1234"')
        self.assertEqual(self.run_scan(Policy(fail_secrets=True))["policy"]["exit_code"],1)


class AdapterTests(Workspace):
    def test_missing_disabled(self):
        a = Adapter("semgrep",True)
        a.binary = None
        self.assertEqual(a.scan(()).state,"unavailable")
        a.enabled = False
        self.assertEqual(a.scan(()).state,"skipped")

    def fake(self, body, name="semgrep"):
        fake = self.work/"tool"
        fake.write_text("#!"+sys.executable+"\nimport sys,json,pathlib\n"+body)
        fake.chmod(0o700)
        a = Adapter(name, True)
        a.binary = str(fake)
        return a

    def test_snapshot_adapter(self):
        body = """p=pathlib.Path('input/file0.py')
assert p.read_text()=='eval(x)'
pathlib.Path(sys.argv[sys.argv.index('--output')+1]).write_text(json.dumps({'errors':[],'results':[
{'check_id':'supplyguard-eval','path':str(p),'start':{'line':1},'extra':{'lines':'SECRET'}}]}))"""
        r = self.fake(body).scan((Source("foo.py","eval(x)"),))
        self.assertEqual(r.findings[0].path,"foo.py")
        self.assertNotIn("SECRET",repr(r))

    def test_gitleaks(self):
        a = Adapter("gitleaks",True)
        r = a.parse([{"File":"input/file0.txt","StartLine":1,"RuleID":"sg-access-id","Secret":"hidden"}],{"file0.txt":"foo.env"})
        self.assertEqual(r.findings[0].rule.id,"SG011")
        self.assertNotIn("hidden",repr(r))

    def test_traversal_rejected(self):
        with self.assertRaises(ValueError):
            Adapter("gitleaks",True).parse([{"File":"../file0","StartLine":1}],{"file0":"foo.env"})

    def test_bad_tool_output(self):
        a = self.fake("pathlib.Path(sys.argv[sys.argv.index('--output')+1]).write_text('bad')")
        self.assertEqual(a.scan((Source("x.py","pass"),)).state,"failed")

    def test_timeout(self):
        a = self.fake("import time; time.sleep(60)")
        wait = subprocess.Popen.wait
        with patch.object(subprocess.Popen,"wait",lambda proc,timeout=None: wait(proc,0.02 if timeout else None)):
            r = a.scan((Source("x.py","pass"),))
        self.assertEqual(r.diagnostics,["scanner timeout"])

    def test_exception_diagnostic(self):
        a = Adapter("semgrep",True)
        a.binary = "/test/tool"
        with patch.object(a,"scan",side_effect=ValueError("synthetic-sensitive-text")):
            r = execute(a,())
            self.assertEqual(r.state,"failed")
            self.assertNotIn("synthetic-sensitive-text",repr(r))


class CliTests(Workspace):
    def test_history_sarif_html(self):
        r = self.cli("scan",DEMO,"--fail-on","high","--format","json")
        self.assertEqual(r.returncode,1,r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(len(data["findings"]),12)
        s = json.loads(self.cli("report","--format","sarif").stdout)
        self.assertEqual(s["version"],"2.1.0")
        run = s["runs"][0]
        ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        for row in run["results"]:
            self.assertIn(row["ruleId"],ids)
            self.assertGreaterEqual(row["locations"][0]["physicalLocation"]["region"]["startLine"],1)
        self.assertTrue(self.cli("history").stdout.startswith("1 "))
        data["findings"][0]["path"] = "<script>alert(1)</script>"
        self.assertIn("&lt;script&gt;",render(data,"html"))
        self.assertNotIn("<script>",render(data,"html"))

    def test_baseline_no_overwrite(self):
        b = self.work/"baseline"
        args = ("baseline","create",DEMO,"--output",b)
        self.assertEqual(self.cli(*args).returncode,0)
        self.assertEqual(self.cli(*args).returncode,2)
        res = self.cli("baseline","compare",DEMO,"--baseline",b,"--format","json")
        self.assertEqual(len(json.loads(res.stdout)["baseline"]["existing"]),12)

    def test_invalid_policy(self):
        p = self.work/"policy"
        p.write_text("required: [secretTypo]")
        self.assertEqual(self.cli("scan",DEMO,"--policy",p).returncode,2)

    def test_empty_sarif(self):
        self.assertEqual(sarif(self.run_scan())["runs"][0]["results"],[])


class ReviewTests(Workspace):
    def test_ambiguous_policy(self):
        p = self.work/"config"
        p.write_text("fail_on: high\nfail_on: low")
        with self.assertRaises(ValueError):
            load_policy(p)

    def test_package_metadata_never_sends_detected_value(self):
        token = "SyntheticOnly1234"
        sources = (Source("secrets.py",f'api_key = "{token}"'),Source("requirements.txt",token+"==1"))
        r = Dependencies(self.state,False,httpx.MockTransport(self.fail)).scan(sources)
        self.assertEqual(r.packages,[])
        self.assertEqual(r.state,"partial")

    def test_lexical_limit(self):
        (self.repo/"code.py").write_text("+"*8192+"1")
        self.assertEqual(self.run_scan()["policy"]["exit_code"],3)

    def test_function_identity(self):
        (self.repo/"code.py").write_text("def first(x):\n return eval(x)")
        reference = baseline(self.run_scan())
        (self.repo/"code.py").write_text("def second(x):\n return eval(x)")
        r = self.run_scan(Policy(fail_new="high"),reference)
        self.assertEqual(len(r["baseline"]["resolved"]),1)
        self.assertEqual(len(r["baseline"]["new"]),1)

    def test_invalid_manifest(self):
        (self.repo/"pyproject.toml").write_text('[project]\ndependencies="foo"')
        r = self.run_scan()
        self.assertEqual(r["policy"]["exit_code"],3)
        self.assertEqual(r["packages"],[])

    def test_scanner_version_probe(self):
        a = AdapterTests.fake(self, "print('synthetic-freeform')")
        self.assertEqual(a.installed_version(),"version unknown")
        a = AdapterTests.fake(self, "print('v1.2.3')")
        self.assertEqual(a.installed_version(),"1.2.3")


class IntelligenceTests(Workspace):
    def test_stale_negative_cache(self):
        import sqlite3
        files = (Source("requirements.txt", "foo==1"),)
        transport = httpx.MockTransport(lambda req: httpx.Response(200, stream=httpx.ByteStream(b"{}")))
        Dependencies(self.state, False, transport).scan(files)
        with sqlite3.connect(self.state/"osv.sqlite") as db:
            db.execute("UPDATE cache SET stamp = 0")
        result = Dependencies(self.state, True, httpx.MockTransport(self.fail)).scan(files)
        self.assertEqual(result.packages[0]["status"], "data_unavailable")

    def test_unknown_osv_response_cannot_be_clean(self):
        with self.assertRaises(ValueError):
            normalize({"message": "unrecognized response"})
