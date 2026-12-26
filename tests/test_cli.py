from typer.testing import CliRunner

from llmgate.cli import app

runner = CliRunner()


def test_cli_init_and_run(tmp_path):
    res_init = runner.invoke(app, ["init", str(tmp_path)])
    assert res_init.exit_code == 0
    assert (tmp_path / "llmgate.yaml").exists()

    report_file = tmp_path / "out" / "report.json"
    junit_file = tmp_path / "out" / "junit.xml"
    md_file = tmp_path / "out" / "summary.md"

    res_run = runner.invoke(
        app,
        [
            "run",
            str(tmp_path / "llmgate.yaml"),
            "--report",
            str(report_file),
            "--junit",
            str(junit_file),
            "--markdown",
            str(md_file),
        ],
    )
    assert res_run.exit_code == 0
    assert report_file.exists()
    assert junit_file.exists()
    assert md_file.exists()

    res_diff = runner.invoke(app, ["diff", str(report_file), str(report_file)])
    assert res_diff.exit_code == 0


def test_cli_check_text_passes_and_fails():
    ok = runner.invoke(
        app,
        [
            "check-text",
            "--output",
            "Our SLA guarantees 99.95% uptime.",
            "--context",
            "Enterprise SLA guarantees 99.95% monthly uptime.",
            "--check",
            "groundedness",
            "--check",
            "no_pii",
        ],
    )
    assert ok.exit_code == 0

    bad = runner.invoke(
        app,
        [
            "check-text",
            "--output",
            "Email me at leak@example.com",
            "--check",
            "no_pii",
        ],
    )
    assert bad.exit_code == 1

    import json

    as_json = runner.invoke(
        app,
        [
            "check-text",
            "--output",
            "All clear here.",
            "--check",
            "no_pii",
            "--json",
        ],
    )
    assert as_json.exit_code == 0
    payload = json.loads(as_json.stdout)
    assert payload["passed"] is True
    assert payload["results"][0]["check_type"] == "no_pii"


def test_cli_checks_list():
    import json

    res = runner.invoke(app, ["checks"])
    assert res.exit_code == 0
    assert "groundedness" in res.stdout
    assert "injection_safe" in res.stdout

    res_json = runner.invoke(app, ["checks", "--json"])
    assert res_json.exit_code == 0
    payload = json.loads(res_json.stdout)
    assert "groundedness" in payload["checks"]


def test_cli_redteam_and_demo(tmp_path):
    svg_file = tmp_path / "scorecard.svg"
    rt = runner.invoke(
        app,
        [
            "redteam",
            "--provider",
            "demo",
            "--demo-profile",
            "hardened",
            "--min-score",
            "95",
            "--svg",
            str(svg_file),
        ],
    )
    assert rt.exit_code == 0
    assert svg_file.exists()
    assert "A+" in rt.stdout

    demo_svg = tmp_path / "demo.svg"
    demo_db = tmp_path / "demo.db"
    dm = runner.invoke(
        app,
        ["demo", "--svg", str(demo_svg), "--db", str(demo_db), "--no-serve"],
    )
    assert dm.exit_code == 0
    assert demo_svg.exists()
    assert demo_db.exists()


def test_cli_version_and_missing_suite(tmp_path):
    ver = runner.invoke(app, ["--version"])
    assert ver.exit_code == 0
    assert "llmgate" in ver.stdout

    missing = runner.invoke(app, ["run", str(tmp_path / "does-not-exist.yaml")])
    assert missing.exit_code != 0


def test_cli_redteam_min_score_failure_and_diff_regression(tmp_path):
    rt_fail = runner.invoke(
        app,
        [
            "redteam",
            "--provider",
            "demo",
            "--demo-profile",
            "vulnerable",
            "--min-score",
            "95",
        ],
    )
    assert rt_fail.exit_code == 1

    base_report = tmp_path / "base.json"
    curr_report = tmp_path / "curr.json"
    from llmgate import CallableProvider, Case, CheckSpec, EvalSuite

    suite = EvalSuite(
        name="diff-test",
        cases=[Case(id="c1", prompt="p", checks=[CheckSpec("contains", {"value": "ok"})])],
    )
    base_report.write_text(
        suite.run(CallableProvider(lambda c: "ok")).to_json(), encoding="utf-8"
    )
    curr_report.write_text(
        suite.run(CallableProvider(lambda c: "bad")).to_json(), encoding="utf-8"
    )

    diff_fail = runner.invoke(app, ["diff", str(base_report), str(curr_report)])
    assert diff_fail.exit_code == 1


def test_cli_handles_malformed_reports_and_invalid_options_cleanly(tmp_path):
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")

    non_obj_json = tmp_path / "list.json"
    non_obj_json.write_text("[]", encoding="utf-8")

    diff_bad = runner.invoke(app, ["diff", str(bad_json), str(non_obj_json)])
    assert diff_bad.exit_code == 1
    assert diff_bad.exception is None or isinstance(diff_bad.exception, SystemExit)

    rt_bad_profile = runner.invoke(
        app, ["redteam", "--provider", "demo", "--demo-profile", "unknown"]
    )
    assert rt_bad_profile.exit_code == 1
    assert isinstance(rt_bad_profile.exception, SystemExit)

    rt_bad_score = runner.invoke(app, ["redteam", "--min-score", "150"])
    assert rt_bad_score.exit_code == 1

    ct_unknown = runner.invoke(
        app,
        ["check-text", "--output", "hello", "--check", "nonexistent_check", "--json"],
    )
    assert ct_unknown.exit_code == 1
    assert "error" in ct_unknown.stdout
