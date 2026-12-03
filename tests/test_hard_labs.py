"""Very Hard and Insane labs (templates/hard-labs.md): the catalogue's rules, the academy's two new levels and the shipped
solution scripts' form. The scripts themselves are run end to end by tests/test_labs.py (in this process, vulnerable
and patched builds) and tests/test_hard_gateway.py (as a separate process, through the gateway).
"""
from __future__ import annotations

import ast
import html
import re
import sys

import pytest

PREFIX = {"rest": "REST", "soap": "SOAP", "graphql": "GQL"}
CATEGORY = {"rest": "rest-api", "soap": "soap-api", "graphql": "graphql-api"}
BUILT = ("rest", "soap", "graphql")  # API types whose 8 hard labs are in the catalogue


def _hard():
    from nexamart.labs import catalog

    return [lab for lab in catalog.LABS if lab.hard]


def test_hard_labs_follow_the_spread_ids_and_order():
    from nexamart.labs import catalog

    hard = _hard()
    assert sorted({lab.api for lab in hard}) == sorted(BUILT)
    expected = [f"{PREFIX[api]}-{level}-0{i}" for api in ("rest", "soap", "graphql") if api in BUILT
                for level in ("VH", "INS") for i in range(1, 5)]
    assert [lab.id for lab in hard] == expected, "order: REST VH, REST INS, SOAP VH, SOAP INS, GQL VH, GQL INS"
    others = [lab for lab in catalog.LABS if not lab.hard]
    assert [lab.order for lab in hard] == list(range(len(others) + 1, len(catalog.LABS) + 1)), "after the other labs"
    for lab in hard:
        level = catalog.VERY_HARD if "-VH-" in lab.id else catalog.INSANE
        assert lab.difficulty == level and lab.category == CATEGORY[lab.api], lab.id
    for api in BUILT:
        assert {lab.engine for lab in hard if lab.api == api} == set(catalog.ENGINES), f"{api}: spread the engines"


def test_hard_labs_meet_the_level_rules():
    from nexamart.labs import catalog

    for lab in _hard():
        assert lab.technique == lab.techniques[0] and lab.technique not in catalog.API_CATEGORIES, lab.id
        if lab.difficulty == catalog.INSANE:
            assert len(set(lab.techniques)) >= 2, f"{lab.id}: an Insane chain uses two techniques"
        else:
            assert lab.techniques == [lab.technique], lab.id
        assert len(lab.hints) >= 3 and lab.root_cause and lab.remediation and lab.reset_procedure, lab.id
        assert len(lab.source_to_sink) >= 4 and lab.objective and lab.success, lab.id
        assert lab.walkthrough[-1].code == lab.solution_script, f"{lab.id}: the walkthrough ends with solve.py"
        assert len(lab.walkthrough) >= 4, f"{lab.id}: exact requests before the script"


def test_every_category_of_the_range_is_the_technique_of_a_hard_lab():
    from nexamart.labs import catalog

    categories = {lab.category for lab in catalog.LABS if not lab.hard and lab.category not in catalog.API_CATEGORIES}
    assert categories == {"blind", "engine", "error", "oob", "second", "time", "union", "where"}
    missing = categories - {lab.technique for lab in _hard()}
    assert not missing, f"no Very Hard or Insane lab has the technique {sorted(missing)}"


@pytest.mark.parametrize("lab_id", [lab.id for lab in _hard()])
def test_solution_scripts_are_standard_library_command_line_programs(lab_id):
    from nexamart.labs import catalog

    script = catalog.get(lab_id).solution_script
    tree = ast.parse(script)
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= set(sys.stdlib_module_names), f"{lab_id}: not standard library: {imported - set(sys.stdlib_module_names)}"
    assert script.startswith("#!/usr/bin/env python3\n") and lab_id in ast.get_docstring(tree)
    assert "def solve(shop, args):" in script and 'if __name__ == "__main__":' in script
    for placeholder in ("{collab}", "{marker}", "{threshold}", "{cap}"):  # the academy fills these in walkthroughs
        assert placeholder not in script


def test_academy_shows_the_two_new_levels(env):
    from nexamart.academy import presentation
    from nexamart.labs import catalog

    a = env.academy.test_client()
    page = a.get("/").get_data(as_text=True)
    levels = re.findall(r'<option value="([^"]+)" ?>', page.split('name="level"', 1)[1].split("</select>", 1)[0])
    assert levels == list(catalog.DIFFICULTY_ORDER) == ["Beginner", "Intermediate", "Advanced", "Very Hard", "Insane"]
    bars = re.findall(r'<div class="bar-line"><span>([^<]+)</span>', page)
    assert bars[-5:] == levels, "one bar per difficulty, in order"
    assert '<span class="badge b-very-hard">Very Hard</span>' in page and '<span class="badge b-insane">Insane</span>' in page
    for level in ("Very Hard", "Insane"):
        shown = re.findall(r'<a class="card lab-card" href="/labs/([^"]+)"[^>]*data-level="([^"]+)"[^>]*(?<!hidden)>',
                           a.get("/", query_string={"level": level}).get_data(as_text=True))
        visible = {lab_id for lab_id, lv in shown}
        assert visible == {lab.id for lab in catalog.LABS if lab.difficulty == level}, level
    progress = a.get("/progress").get_data(as_text=True)
    assert "b-very-hard" in progress and "b-insane" in progress
    css = a.get("/static/academy.css").get_data(as_text=True)
    assert ".b-very-hard { background: var(--violet-bg); color: var(--violet); }" in css
    assert ".b-insane { background: var(--insane-bg); color: var(--insane); }" in css
    assert "--insane: #fff1f2; --insane-bg: #881337;" in css  # one solid colour pair, readable in both themes
    assert css.count("--violet: ") == 3 and css.count("--violet-bg: ") == 3  # light, dark, and dark by preference
    assert presentation.DIFF_CLASS["Very Hard"] == "b-very-hard" and presentation.DIFF_CLASS["Insane"] == "b-insane"


def spec_source_marker(lab) -> str:
    """A line of the lab's vulnerable function as the lab page shows it (the decorator's vulnerability id)."""
    return f'id=&#34;{lab.vuln_id}&#34;'


def test_hard_lab_pages_do_not_name_the_vulnerable_parameter(env):
    from nexamart.academy import presentation
    from nexamart.labs import catalog

    a = env.academy.test_client()
    environment = a.get("/environment").get_data(as_text=True)
    for lab in _hard():
        env.state.db.execute("DELETE FROM lab_progress WHERE lab_id = %s", (lab.id,))  # not solved, solution unseen
        page = a.get(f"/labs/{lab.id}").get_data(as_text=True)
        assert page.count(presentation.NOT_DISCLOSED) == 2, lab.id  # vulnerable input and query context
        assert page.count(presentation.HELD_BACK) == 3, lab.id  # data flow, root cause, source: they name the way in
        assert lab.parameter not in page and lab.query_context not in page, lab.id
        assert spec_source_marker(lab) not in page, lab.id
        if lab.difficulty == catalog.INSANE:
            assert lab.feature not in lab.route, f"{lab.id}: the route must not give the way in away"
        row = re.search(rf"<tr>(?:(?!</tr>).)*?{re.escape(lab.vuln_id)}<(?:(?!</tr>).)*</tr>", environment, re.S)
        assert row and "Not disclosed" in row.group(0), lab.id
    lab = _hard()[0]  # opening the walkthrough reveals the held-back sections
    page = a.get(f"/labs/{lab.id}").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    a.post(f"/labs/{lab.id}/solution", data={"csrf_token": token})
    page = a.get(f"/labs/{lab.id}").get_data(as_text=True)
    assert presentation.HELD_BACK not in page and spec_source_marker(lab) in page and "solve.py" in page
    env.state.db.execute("DELETE FROM lab_progress WHERE lab_id = %s", (lab.id,))
    dashboard = a.get("/").get_data(as_text=True)
    for lab in _hard():  # the dashboard's search text leaves the parameter out too
        search = re.search(rf'href="/labs/{lab.id}"[^>]*data-search="([^"]*)"', dashboard).group(1)
        assert lab.parameter.lower() not in html.unescape(search), lab.id
