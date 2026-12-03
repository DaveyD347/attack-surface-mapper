import json

import pytest

from conftest import DEMO_CT
from surfacemap import __version__
from surfacemap.cli import EXIT_ERROR, EXIT_FAILED, EXIT_OK, main


@pytest.fixture
def run(demo_server, capsys):
    def go(*args, demo=True):
        argv = list(args)
        if demo:
            argv += ["--no-ct", "-i", str(DEMO_CT), "--resolver", demo_server.address, "--as-of", "2026-12-01", "-q"]
        code = main(argv)
        out, err = capsys.readouterr()
        return code, out, err

    return go


def test_default_command_is_scan(run):
    code, out, _ = run("example.com", "--no-color")
    assert code == EXIT_OK
    assert "surfacemap" in out and "CRITICAL  ASM-001  old-blog.example.com" in out


@pytest.mark.parametrize(("severity", "expected"), [("critical", EXIT_FAILED), ("high", EXIT_FAILED)])
def test_fail_on(run, severity, expected):
    assert run("example.com", "--fail-on", severity)[0] == expected


def test_fail_on_passes_when_nothing_matches(run):
    assert run("example.com", "--skip", "ASM-001,ASM-002", "--fail-on", "high")[0] == EXIT_OK


def test_json_output_and_files(run, tmp_path):
    out_file, json_file, urls = tmp_path / "r.md", tmp_path / "r.json", tmp_path / "urls.txt"
    code, out, _ = run(
        "example.com", "-f", "markdown", "-o", str(out_file), "--json-file", str(json_file), "--export-urls", str(urls)
    )
    assert code == EXIT_OK and out == ""
    assert out_file.read_text(encoding="utf-8").startswith("# Attack surface")
    assert json.loads(json_file.read_text(encoding="utf-8"))["domain"] == "example.com"
    assert "https://api.example.com/" in urls.read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize("fmt", ["json", "csv", "markdown"])
def test_formats(run, fmt):
    code, out, _ = run("example.com", "-f", fmt)
    assert code == EXIT_OK and "old-blog.example.com" in out


def test_baseline_round_trip(run, tmp_path):
    first = tmp_path / "first.json"
    run("example.com", "--json-file", str(first), "--exclude", "jenkins.example.com")
    code, out, _ = run("example.com", "--baseline", str(first), "--no-color")
    assert code == EXIT_OK
    assert "1 new" in out and "ASM-012  jenkins.example.com" in out


def test_bad_baseline(run, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    code, _, err = run("example.com", "--baseline", str(bad))
    assert code == EXIT_ERROR and "can't read baseline" in err


def test_bad_domain(run):
    code, _, err = run("not_a_domain")
    assert code == EXIT_ERROR and "not a domain" in err


def test_no_ct_needs_input(run):
    code, _, err = run("example.com", "--no-ct", demo=False)
    assert code == EXIT_ERROR and "--no-ct needs" in err


def test_missing_input_file(run, demo_server):
    code, _, err = run("example.com", "--no-ct", "-i", "nope.json", "--resolver", demo_server.address, demo=False)
    assert code == EXIT_ERROR and "no names to map" in err


def test_bad_arguments(run):
    with pytest.raises(SystemExit):
        run("example.com", "--fail-on", "urgent")
    with pytest.raises(SystemExit):
        run("example.com", "--as-of", "yesterday")
    with pytest.raises(SystemExit):
        run("example.com", "--concurrency", "0")


def test_progress_goes_to_stderr(demo_server, capsys):
    main(["example.com", "--no-ct", "-i", str(DEMO_CT), "--resolver", demo_server.address, "-f", "json"])
    out, err = capsys.readouterr()
    assert "[surfacemap] resolving" in err and json.loads(out)


def test_export_command(run, tmp_path):
    report = tmp_path / "r.json"
    run("example.com", "--json-file", str(report))
    code, out, _ = run("export", str(report), demo=False)
    assert code == EXIT_OK and "https://example.com/" in out
    code, out, _ = run("export", str(report), "--format", "names", demo=False)
    assert "\nmail.example.com\n" in out


def test_export_rejects_other_json(run, tmp_path):
    other = tmp_path / "other.json"
    other.write_text('{"hello": 1}', encoding="utf-8")
    code, _, err = run("export", str(other), demo=False)
    assert code == EXIT_ERROR and "not a surfacemap JSON report" in err
    code, _, err = run("export", str(tmp_path / "missing.json"), demo=False)
    assert code == EXIT_ERROR


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
def test_rules(run, fmt):
    code, out, _ = run("rules", "-f", fmt, demo=False)
    assert code == EXIT_OK and "ASM-001" in out and "ASM-013" in out


def test_explain(run):
    code, out, _ = run("explain", "asm-004", demo=False)
    assert code == EXIT_OK and "SERVFAIL" in out and "Fix:" in out
    assert run("explain", "ASM-999", demo=False)[0] == EXIT_ERROR


def test_no_command_prints_help(run):
    assert run(demo=False)[0] == EXIT_ERROR


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out
