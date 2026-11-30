"""All configuration paths refer to trusted operator-selected files."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3

import click
import yaml
from .dependencies import sbom
from .engine import baseline, load_baseline, load_policy, scan
from .external import Adapter
from .model import LEVELS
from .reporting import history_db, render

FORMATS = click.Choice(["terminal", "json", "html", "sarif"])
PATH = click.Path(path_type=Path)


@click.group()
@click.option("--state", type=PATH, envvar="SUPPLYGUARD_STATE", default=lambda: Path.home()/".local/state/supplyguard",
              help="Private trusted directory outside scan roots.")
@click.pass_context
def app(ctx: click.Context, state: Path) -> None:
    """Inspect source repositories and enforce review policies."""
    ctx.obj = state.absolute()


def prepare(state: Path, root: Path | None = None) -> None:
    if root is not None and state.resolve().is_relative_to(root.resolve()):
        raise click.ClickException("Select a trusted --state directory outside the repository.")
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.is_symlink() or state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        raise click.ClickException("State directory must be private, owned by the current user (0700).")


def persist(state: Path, report: dict) -> None:
    with closing(history_db(state)) as db, db:
        db.execute("INSERT INTO scans(stamp,report) VALUES(?,?)", (report["timestamp"], json.dumps(report)))


def emit(report: dict, fmt: str) -> None:
    text = render(report, fmt)
    if fmt == "terminal":
        try:
            from rich.console import Console
            Console().print(text, markup=False, highlight=False)
            return
        except ImportError:
            pass
    click.echo(text)


@app.command("scan")
@click.argument("root", type=PATH, default=".")
@click.option("--offline/--online", default=True, help="Default offline. Online sends exact package metadata to OSV.")
@click.option("--external", is_flag=True, help="Run installed Semgrep and Gitleaks with bundled local rules.")
@click.option("--format", "fmt", type=FORMATS, default="terminal")
@click.option("--fail-on", type=click.Choice(LEVELS[1:]))
@click.option("--policy", type=PATH)
@click.option("--baseline", "prior", type=PATH)
@click.option("--sbom", "bill", type=PATH, help="Create a new CycloneDX JSON file.")
@click.pass_obj
def scan_cmd(state, root, offline, external, fmt, fail_on, policy, prior, bill):
    """Scan ROOT, persist a normalized report and evaluate the policy."""
    prepare(state, root)
    p = load_policy(policy)
    if fail_on:
        p.fail_on = fail_on
    report = scan(root, state, offline, external, p, load_baseline(prior) if prior else None)
    persist(state, report)
    if bill:
        try:
            content = sbom(report["packages"])
        except ImportError:
            raise click.UsageError("Install supplyguard[sbom] for CycloneDX output.") from None
        with bill.open("x") as fp:
            fp.write(content)
    emit(report, fmt)
    raise click.exceptions.Exit(report["policy"]["exit_code"])


@app.group("baseline")
def baseline_cmd():
    """Track finding fingerprints across repository snapshots."""


@baseline_cmd.command("create")
@click.argument("root", type=PATH, default=".")
@click.option("--output", type=PATH, default="supplyguard-baseline.json")
@click.option("--online", is_flag=True)
@click.option("--external", is_flag=True)
@click.pass_obj
def create(state, root, output, online, external):
    """Capture the current findings in a new file."""
    prepare(state, root)
    report = scan(root, state, not online, external, load_policy(None), None)
    if report["policy"]["exit_code"] == 3:
        emit(report, "terminal")
        raise click.exceptions.Exit(3)
    with output.open("x") as fp:
        json.dump(baseline(report), fp, indent=2)
    click.echo("Created baseline.")


@baseline_cmd.command("compare")
@click.argument("root", type=PATH, default=".")
@click.option("--baseline", "prior", type=PATH, default="supplyguard-baseline.json")
@click.option("--policy", type=PATH)
@click.option("--format", "fmt", type=FORMATS, default="terminal")
@click.pass_context
def compare(ctx, root, prior, policy, fmt):
    """Run an offline scan and compare with an existing baseline."""
    ctx.invoke(scan_cmd, root=root, prior=prior, policy=policy, fmt=fmt)


@app.command()
@click.option("--format", "fmt", type=FORMATS, default="terminal")
@click.option("--id", "scan_id", type=int)
@click.pass_obj
def report(state, fmt, scan_id):
    """Render a stored scan (latest by default)."""
    prepare(state)
    with closing(history_db(state)) as db:
        row = (db.execute("SELECT report FROM scans ORDER BY id DESC LIMIT 1") if scan_id is None else
               db.execute("SELECT report FROM scans WHERE id=?", (scan_id,))).fetchone()
    if row is None:
        raise click.UsageError("No matching scan in history.")
    emit(json.loads(row[0]), fmt)


@app.command()
@click.pass_obj
def history(state):
    """List the most recent 50 local scans."""
    prepare(state)
    with closing(history_db(state)) as db:
        for num, stamp in db.execute("SELECT id,stamp FROM scans ORDER BY id DESC LIMIT 50"):
            click.echo(f"{num}  {stamp}")


@app.command()
def doctor():
    """Show scanner availability and adapter compatibility targets."""
    click.echo("Built in: ast, secrets, configuration, dependencies")
    for name, compat in (("semgrep", "1.x"), ("gitleaks", "8.19+ dir subcommand")):
        status = Adapter(name, True, Path.cwd()).installed_version()
        click.echo(f"{name}: {status} (expects {compat})")


def command_group() -> click.Group:
    """The full UI supplies typed root options and Rich help; both UIs share commands."""
    try:
        import typer
        from typer.main import get_group
    except ImportError:
        return app
    ui = typer.Typer(add_completion=False, pretty_exceptions_enable=False)

    @ui.callback()
    def configure(
        ctx: typer.Context,
        state: Path = typer.Option(
            Path.home()/".local/state/supplyguard", "--state", envvar="SUPPLYGUARD_STATE",
            help="Private trusted directory outside scan roots.",
        ),
    ) -> None:
        """Inspect source repositories and enforce review policies."""
        ctx.obj = state.absolute()

    group = get_group(ui)
    for name, command in app.commands.items():
        group.add_command(command, name)
    return group


def main():
    try:
        raise SystemExit(command_group()(standalone_mode=False))
    except click.exceptions.Abort:
        raise SystemExit(2) from None
    except click.ClickException as e:
        e.show()
        raise SystemExit(2) from None
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, sqlite3.Error, yaml.YAMLError):
        click.echo("Invalid input, inaccessible path or storage error.", err=True)
        raise SystemExit(2) from None
