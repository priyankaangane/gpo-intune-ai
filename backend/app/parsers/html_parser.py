"""
Parser for GPO reports saved from Group Policy Management
(Save Report... -> HTML).

Extracts:
- GPO name
- Data collection timestamp
- General GPO details
- GPO links
- Security filtering
- Delegation permissions
- Computer and User Configuration statuses
- Policy definitions source
- Administrative Template policy settings
- Policy comments, descriptions and supported OS
- Empty configuration scopes
- Unparsed configuration tables
"""

from __future__ import annotations

import copy
import re
import sys
from pathlib import Path

from bs4 import BeautifulSoup, Tag

from app.models.gpo import (
    GpoReport,
    GpoLink,
    GpoDelegation,
    PolicySetting,
)


_STATE_WORDS = {
    "not configured": "Not configured",
    "enabled": "Enabled",
    "disabled": "Disabled",
}

_GENERAL_KEYS = {
    "Domain",
    "Owner",
    "Created",
    "Modified",
    "User Revisions",
    "Computer Revisions",
    "Unique ID",
    "GPO Status",
}

_STATUS_SUFFIX = re.compile(
    r"\s*\((enabled|disabled|all settings disabled[^)]*)\)\s*$",
    re.IGNORECASE,
)

_SCOPES = {
    "Computer Configuration": "Device",
    "User Configuration": "User",
}


# ---------------------------------------------------------------------
# Basic HTML helpers
# ---------------------------------------------------------------------

def decode_report(data: bytes | str) -> str:
    """Decode a GPMC HTML report."""

    if isinstance(data, str):
        return data

    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")

    for encoding in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            text = data.decode(encoding)

            if "<html" in text.lower():
                return text

        except UnicodeError:
            continue

    return data.decode("utf-8", errors="replace")


def _clean(el) -> str:
    """Return normalized text from an HTML element."""

    return " ".join(
        el.get_text(" ", strip=True)
        .replace("\xa0", " ")
        .split()
    )


def _own_rows(table: Tag) -> list[Tag]:
    """Return only rows belonging directly to this table."""

    return [
        tr
        for tr in table.find_all("tr")
        if tr.find_parent("table") is table
    ]


def _own_cells(row: Tag) -> list[Tag]:
    """Return only direct cells belonging to this row."""

    return row.find_all(
        ["td", "th"],
        recursive=False,
    )


def _plain_text(html_fragment: str) -> str:
    """Convert HTML stored inside an attribute into readable text."""

    soup = BeautifulSoup(html_fragment, "lxml")

    for br in soup.find_all("br"):
        br.replace_with("\n")

    lines = [
        " ".join(line.split())
        for line in soup.get_text().splitlines()
    ]

    return "\n".join(
        line for line in lines if line
    )


# ---------------------------------------------------------------------
# Policy setting helpers
# ---------------------------------------------------------------------

def _option_pairs(container: Tag) -> list[str]:
    """Read label/value option tables nested inside a Setting cell."""

    pairs: list[str] = []

    for nested in container.find_all("table"):

        for row in _own_rows(nested):

            cells = [
                c
                for c in (
                    _clean(x)
                    for x in _own_cells(row)
                )
                if c
            ]

            if len(cells) >= 2:
                pairs.append(
                    f"{cells[0].rstrip(':').strip()}: "
                    f"{' '.join(cells[1:])}"
                )

            elif len(cells) == 1:
                pairs.append(cells[0])

    return pairs


def _state_and_values(
    setting_cell: Tag,
) -> tuple[str, list[str]]:
    """Extract the policy state and any nested configuration values."""

    values = _option_pairs(setting_cell)

    shell = copy.copy(setting_cell)

    for nested in shell.find_all("table"):
        nested.decompose()

    text = _clean(shell)
    lowered = text.lower()

    for word, label in _STATE_WORDS.items():

        if lowered.startswith(word):
            return label, values

    return text, values


# ---------------------------------------------------------------------
# Configuration hierarchy helpers
# ---------------------------------------------------------------------

def _heading_text(container: Tag) -> str:
    """Find the heading immediately before a container."""

    heading = container.find_previous_sibling(True)

    if isinstance(heading, Tag):

        span = heading.find(
            "span",
            class_="sectionTitle",
        )

        if span:
            return _clean(span)

    return ""


def _category_path(
    table: Tag,
    scope_container: Tag,
) -> str:
    """
    Build the policy hierarchy.

    Example:
    Computer Configuration /
    Administrative Templates /
    Windows Components /
    Windows Hello for Business
    """

    titles: list[str] = []

    for parent in table.parents:

        if (
            isinstance(parent, Tag)
            and "container" in parent.get("class", [])
        ):

            titles.append(_heading_text(parent))

            if parent is scope_container:
                break

    parts: list[str] = []

    for title in reversed(titles):

        title = _STATUS_SUFFIX.sub("", title).strip()

        if not title or title.lower() == "policies":
            continue

        parts.extend(
            p.strip()
            for p in title.split("/")
            if p.strip()
        )

    return " / ".join(parts)


# ---------------------------------------------------------------------
# Report-level extraction helpers
# ---------------------------------------------------------------------

def _find_section_heading(
    soup: BeautifulSoup,
    heading_text: str,
) -> Tag | None:
    """Find a heading by its normalized visible text."""

    target = heading_text.strip().lower()

    for element in soup.find_all(
        ["h1", "h2", "h3", "h4", "div", "span", "td"],
    ):

        text = _clean(element).lower()

        if text == target:
            return element

    return None


def _tables_after_heading(
    heading: Tag | None,
) -> list[Tag]:
    """
    Find tables following a report-level section heading.

    Stops when another report section heading is encountered.
    """

    if heading is None:
        return []

    tables: list[Tag] = []

    for element in heading.find_all_next(
        ["table", "h1", "h2", "h3", "h4"],
    ):

        if element.name in {"h1", "h2", "h3", "h4"}:
            break

        if element.name == "table":
            tables.append(element)

    return tables


def _find_table_by_headers(
    soup: BeautifulSoup,
    expected_headers: list[str],
) -> Tag | None:
    """Find a table by matching its first row's column headings."""

    expected = [
        h.strip().lower()
        for h in expected_headers
    ]

    for table in soup.find_all("table"):

        rows = _own_rows(table)

        if not rows:
            continue

        headers = [
            _clean(cell).lower()
            for cell in _own_cells(rows[0])
        ]

        if headers[:len(expected)] == expected:
            return table

    return None


def _extract_report_timestamp(
    soup: BeautifulSoup,
) -> str:
    """Extract the Data collected on timestamp."""

    element = soup.find(id="dtstamp")

    if element:
        text = _clean(element)

        return re.sub(
            r"^Data collected on:\s*",
            "",
            text,
            flags=re.IGNORECASE,
        ).strip()

    return ""


def _extract_gpo_links(
    soup: BeautifulSoup,
    report: GpoReport,
) -> None:
    """Extract the Links table."""

    table = _find_table_by_headers(
        soup,
        ["Location", "Enforced", "Link Status", "Path"],
    )

    if table is None:
        report.unparsed_sections.append(
            "Links section: matching table not found"
        )
        return

    for row in _own_rows(table)[1:]:

        cells = _own_cells(row)

        if len(cells) < 4:
            continue

        values = [_clean(cell) for cell in cells]

        if not any(values):
            continue

        report.links.append(
            GpoLink(
                location=values[0],
                enforced=values[1],
                link_status=values[2],
                path=values[3],
            )
        )

    # Capture the explanatory note near the Links table.
    parent = table.parent

    if parent:

        text = _clean(parent)

        note = (
            "This list only includes links in the domain "
            "of the GPO."
        )

        if note.lower() in text.lower():
            report.link_scope_note = note


def _extract_security_filtering(
    soup: BeautifulSoup,
    report: GpoReport,
) -> None:
    """Extract names from the Security Filtering table."""

    table = _find_table_by_headers(
        soup,
        ["Name"],
    )

    if table is None:
        report.unparsed_sections.append(
            "Security Filtering section: matching table not found"
        )
        return

    # Avoid selecting a table that is actually a different report table.
    heading = _find_section_heading(
        soup,
        "Security Filtering",
    )

    if heading is not None:

        candidate_tables = _tables_after_heading(heading)

        if candidate_tables:
            table = candidate_tables[0]

    for row in _own_rows(table)[1:]:

        cells = _own_cells(row)

        if not cells:
            continue

        name = _clean(cells[0])

        if name:
            report.security_filtering.append(name)


def _extract_delegation(
    soup: BeautifulSoup,
    report: GpoReport,
) -> None:
    """Extract the Delegation permissions table."""

    table = _find_table_by_headers(
        soup,
        ["Name", "Allowed Permissions", "Inherited"],
    )

    if table is None:
        report.unparsed_sections.append(
            "Delegation section: matching table not found"
        )
        return

    for row in _own_rows(table)[1:]:

        cells = _own_cells(row)

        if len(cells) < 3:
            continue

        values = [_clean(cell) for cell in cells]

        if not any(values):
            continue

        report.delegation.append(
            GpoDelegation(
                name=values[0],
                allowed_permissions=values[1],
                inherited=values[2],
            )
        )


def _extract_configuration_statuses(
    soup: BeautifulSoup,
    report: GpoReport,
) -> None:
    """Extract Enabled/Disabled status for Computer and User Configuration."""

    for span in soup.find_all(
        "span",
        class_="sectionTitle",
    ):

        title = _clean(span)

        match = re.match(
            r"^(Computer Configuration|User Configuration)"
            r"\s*\((.*?)\)\s*$",
            title,
            flags=re.IGNORECASE,
        )

        if not match:
            continue

        section_name = match.group(1).lower()
        status = match.group(2).strip()

        if section_name == "computer configuration":
            report.computer_configuration_status = status

        elif section_name == "user configuration":
            report.user_configuration_status = status


def _extract_policy_definitions_source(
    soup: BeautifulSoup,
) -> str:
    """Extract the ADMX policy definitions source note."""

    text = _clean(soup)

    match = re.search(
        r"Policy definitions\s*\(ADMX files\)\s*"
        r"retrieved from the [^.]+\.",
        text,
        flags=re.IGNORECASE,
    )

    if match:
        return match.group(0)

    return ""


# ---------------------------------------------------------------------
# Main GPO parser
# ---------------------------------------------------------------------

def parse_gpo_html(
    data: bytes | str,
    source_file: str = "",
) -> GpoReport:
    """Parse one GPO HTML report."""

    soup = BeautifulSoup(
        decode_report(data),
        "lxml",
    )

    report = GpoReport(
        source_file=source_file,
    )

    # -------------------------------------------------------------
    # 1. GPO name
    # -------------------------------------------------------------

    name_cell = soup.find(class_="gponame")

    if name_cell and _clean(name_cell):
        report.gpo_name = _clean(name_cell)

    elif soup.title and soup.title.string:
        report.gpo_name = soup.title.string.strip()

    else:
        report.gpo_name = (
            Path(source_file).stem
            if source_file
            else "Unknown GPO"
        )

    # -------------------------------------------------------------
    # 2. Data collection timestamp
    # -------------------------------------------------------------

    report.data_collected_on = _extract_report_timestamp(soup)

    # -------------------------------------------------------------
    # 3. General details
    # -------------------------------------------------------------

    for row in soup.find_all("tr"):

        cells = _own_cells(row)

        if (
            len(cells) == 2
            and _clean(cells[0]) in _GENERAL_KEYS
        ):

            report.details.setdefault(
                _clean(cells[0]),
                _clean(cells[1]),
            )

    # -------------------------------------------------------------
    # 4. Links
    # -------------------------------------------------------------

    _extract_gpo_links(
        soup,
        report,
    )

    # -------------------------------------------------------------
    # 5. Security filtering
    # -------------------------------------------------------------

    _extract_security_filtering(
        soup,
        report,
    )

    # -------------------------------------------------------------
    # 6. Delegation
    # -------------------------------------------------------------

    _extract_delegation(
        soup,
        report,
    )

    # -------------------------------------------------------------
    # 7. Computer and User Configuration statuses
    # -------------------------------------------------------------

    _extract_configuration_statuses(
        soup,
        report,
    )

    # -------------------------------------------------------------
    # 8. Policy definitions source
    # -------------------------------------------------------------

    report.policy_definitions_source = (
        _extract_policy_definitions_source(soup)
    )

    # -------------------------------------------------------------
    # 9. Computer Configuration / User Configuration policies
    # -------------------------------------------------------------

    for span in soup.find_all(
        "span",
        class_="sectionTitle",
    ):

        title = _clean(span)

        scope = next(
            (
                scope_value
                for name, scope_value in _SCOPES.items()
                if title.startswith(name)
            ),
            None,
        )

        if scope is None:
            continue

        container = span.parent.find_next_sibling(
            "div",
            class_="container",
        )

        if container is None:
            continue

        tables = [
            table
            for table in container.find_all("table")
            if table.find_parent("table") is None
        ]

        if not tables:

            if (
                "No settings defined" in container.get_text()
                and scope not in report.empty_scopes
            ):
                report.empty_scopes.append(scope)

            continue

        for table in tables:

            rows = _own_rows(table)

            if not rows:
                continue

            header = [
                _clean(cell).lower()
                for cell in _own_cells(rows[0])
            ]

            path = _category_path(
                table,
                container,
            )

            if header[:2] != ["policy", "setting"]:

                if len(rows) >= 2:

                    report.unparsed_sections.append(
                        f"{path} "
                        f"(columns: {', '.join(h for h in header if h)})"
                    )

                continue

            current: PolicySetting | None = None

            for row in rows[1:]:

                cells = _own_cells(row)

                if len(cells) >= 2:

                    state, values = _state_and_values(
                        cells[1],
                    )

                    link = cells[0].find(
                        attrs={
                            "gpmc_settingname": True,
                        },
                    )

                    setting_path = (
                        link.get("gpmc_settingpath", "")
                        if link
                        else ""
                    )

                    current = PolicySetting(
                        parent_policy_name=report.gpo_name,

                        policy_configuration=(
                            " / ".join(
                                p.strip()
                                for p in setting_path.split("/")
                                if p.strip()
                            )
                            if setting_path
                            else path
                        ),

                        policy_name=_clean(cells[0]),

                        state=state,

                        scope=scope,

                        gpo_status=report.gpo_status,

                        values=values,

                        comment=(
                            _clean(cells[2])
                            if len(cells) > 2
                            else ""
                        ),

                        description=(
                            _plain_text(
                                link.get(
                                    "gpmc_settingdescription",
                                    "",
                                )
                            )
                            if link
                            else ""
                        ),

                        supported_on=(
                            link.get("gpmc_supported", "")
                            if link
                            else ""
                        ),
                    )

                    report.policies.append(current)

                elif len(cells) == 1 and current is not None:

                    current.values.extend(
                        _option_pairs(cells[0])
                    )

    return report


# ---------------------------------------------------------------------
# Parse a GPO file from disk
# ---------------------------------------------------------------------

def parse_gpo_file(
    path: str | Path,
) -> GpoReport:

    path = Path(path)

    return parse_gpo_html(
        path.read_bytes(),
        source_file=path.name,
    )


# ---------------------------------------------------------------------
# Console output for testing
# ---------------------------------------------------------------------

if __name__ == "__main__":

    if len(sys.argv) < 2:
        print(
            "Usage: python -m app.parsers.html_parser <file.html>"
        )
        sys.exit(1)

    result = parse_gpo_file(sys.argv[1])

    print("\n========== GPO REPORT ==========")

    print("GPO Name:", result.gpo_name)
    print("Source File:", result.source_file)
    print("Data Collected On:", result.data_collected_on)
    print("GPO Status:", result.gpo_status)

    print("\n========== GENERAL DETAILS ==========")

    for key, value in result.details.items():
        print(f"{key}: {value}")

    print("\n========== LINKS ==========")

    for link in result.links:
        print(
            f"Location: {link.location} | "
            f"Enforced: {link.enforced} | "
            f"Status: {link.link_status} | "
            f"Path: {link.path}"
        )

    print("Link Note:", result.link_scope_note)

    print("\n========== SECURITY FILTERING ==========")

    for entry in result.security_filtering:
        print(entry)

    print("\n========== DELEGATION ==========")

    for entry in result.delegation:
        print(
            f"Name: {entry.name} | "
            f"Permissions: {entry.allowed_permissions} | "
            f"Inherited: {entry.inherited}"
        )

    print("\n========== CONFIGURATION STATUS ==========")

    print(
        "Computer Configuration:",
        result.computer_configuration_status,
    )

    print(
        "User Configuration:",
        result.user_configuration_status,
    )

    print(
        "Policy Definitions Source:",
        result.policy_definitions_source,
    )

    print("\n========== POLICY SETTINGS ==========")

    for item in result.policies:

        print(f"\nScope: {item.scope}")
        print("Configuration:", item.policy_configuration)
        print("Policy:", item.policy_name)
        print("State:", item.state)
        print("Comment:", item.comment)
        print("Description:", item.description)
        print("Supported On:", item.supported_on)

        for value in item.values:
            print("Value:", value)

    print("\n========== EMPTY SCOPES ==========")

    for scope in result.empty_scopes:
        print(scope)

    print("\n========== UNPARSED SECTIONS ==========")

    for section in result.unparsed_sections:
        print(section)

    print("\n========== SUMMARY ==========")

    print("Total Links:", len(result.links))
    print("Security Filtering Entries:", len(result.security_filtering))
    print("Delegation Entries:", len(result.delegation))
    print("Total Policy Settings:", len(result.policies))