# SPDX-License-Identifier: BSD-2-Clause
# SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

"""Check the image's licences label against what the image ships, before the image takes it.

Run in an image's libcheck stage, by the toolchain's Python, with -I,
over the tree the image takes. A repository's Containerfile copies it
from the divbast-ci build context, with build/licences.json. It reads the
licence each shipped part declares:

- each Python package in the venv: its License-Expression, or, for a
  package that declares none, the SPDX expression licences.json gives it,
  read from its licence files, held to the License field and licence
  classifiers its metadata had when they were read, so that new metadata
  fails until someone reads it again; and every crate in each CycloneDX
  SBOM a package carries in its dist-info, as maturin writes one for the
  Rust code it compiles in;
- each DHI package the image adds to the runtime: every License: value of
  its machine-readable copyright file, by the table's SPDX name for each,
  or, for a copyright file that is not machine-readable, the expression
  the table gives it, held to the file's sha256;
- the components of each SBOM --sbom names;
- the table's own terms, this repository's first.

A repository whose image ships more puts a hook, licences_local.py,
beside this script. It is loaded by its path, since -I leaves the
script's directory off sys.path, and defines arguments(parser), which
adds its flags; gather(check, args), which adds what else the image
ships through check.add; and, optionally, claims(package), true for each
DHI package it reads itself instead of by its copyright file.

What the image ships beside its Python packages and their crates,
divbast-pins cannot see before the build: the table's other list holds
their terms, and the check fails, printing the list to set, unless it is
exactly them. divbast-pins writes the label from the table's own terms,
each package's metadata and that list, and takes out an entry the
metadata no longer needs.

It splits every expression on its top-level AND, sorts each OR, and fails
unless the label names exactly those terms: this repository's first, then
the rest in order. A package, a licence name or a copyright file the
table does not know fails too, as does a table entry for a package or a
copyright file the image no longer ships, but for a copyright entry marked
with an "arch" other than --arch's, which that architecture's image does
not carry. Every failure is printed, one
line each, and the exit status is 1 if there was any.
"""

import argparse
import email.message
import email.parser
import hashlib
import importlib.util
import json
import pathlib
import re
import sys
lazy import types
lazy from collections.abc import Callable

# The hook a repository puts beside this script
LOCAL = "licences_local.py"

# A licence identifier, an exception's included: SPDX's own, or a
# LicenseRef- of the table's
IDENTIFIER = re.compile(r"(?:LicenseRef-[A-Za-z0-9.-]+|[A-Za-z0-9][A-Za-z0-9.+-]*)")
TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9][A-Za-z0-9.+-]*)")
OPERATORS = {"AND", "OR", "WITH"}


class ExpressionError(ValueError):
    """An SPDX expression the parser cannot read."""


def tokens(expression: str) -> list[str]:
    """Split an SPDX expression into its words and parentheses."""
    out: list[str] = []
    rest = expression.strip()
    while rest:
        m = TOKEN.match(rest)
        if m is None:
            msg = f"{expression!r} holds {rest!r}, which is no part of an SPDX expression"
            raise ExpressionError(msg)
        word = m.group(1)
        out.append(word.upper() if word.upper() in OPERATORS else word)
        rest = rest[m.end() :].lstrip()
    return out


class Parser:
    """A recursive-descent parser of SPDX expressions, giving each its normal form."""

    def __init__(self, expression: str) -> None:
        """Read expression's tokens."""
        self.expression = expression
        self.words = tokens(expression)
        self.at = 0

    def peek(self) -> str | None:
        """Return the next token, or None at the end."""
        return self.words[self.at] if self.at < len(self.words) else None

    def take(self) -> str:
        """Return the next token, and move past it."""
        word = self.peek()
        if word is None:
            msg = f"{self.expression!r} ends too soon"
            raise ExpressionError(msg)
        self.at += 1
        return word

    def parse(self) -> tuple[str, list]:
        """Return the whole expression as a tree."""
        tree = self.disjunction()
        if self.peek() is not None:
            msg = f"{self.expression!r} has {self.peek()!r} where it should end"
            raise ExpressionError(msg)
        return tree

    def disjunction(self) -> tuple[str, list]:
        """Read terms joined by OR."""
        parts = [self.conjunction()]
        while self.peek() == "OR":
            self.take()
            parts.append(self.conjunction())
        return parts[0] if len(parts) == 1 else ("OR", parts)

    def conjunction(self) -> tuple[str, list]:
        """Read terms joined by AND."""
        parts = [self.atom()]
        while self.peek() == "AND":
            self.take()
            parts.append(self.atom())
        return parts[0] if len(parts) == 1 else ("AND", parts)

    def atom(self) -> tuple[str, list]:
        """Read a licence, with its exception if it has one, or a parenthesised expression."""
        word = self.take()
        if word == "(":
            tree = self.disjunction()
            if self.take() != ")":
                msg = f"{self.expression!r} leaves a parenthesis open"
                raise ExpressionError(msg)
            return tree
        if word in OPERATORS or word == ")" or not IDENTIFIER.fullmatch(word):
            msg = f"{self.expression!r} has {word!r} where a licence should be"
            raise ExpressionError(msg)
        if self.peek() == "WITH":
            self.take()
            exception = self.take()
            if not IDENTIFIER.fullmatch(exception) or exception in OPERATORS:
                msg = f"{self.expression!r} has {exception!r} where an exception should be"
                raise ExpressionError(msg)
            return ("WITH", [word, exception])
        return ("ID", [word])


def render(tree: tuple[str, list], *, nested: bool) -> str:
    """Write a tree in its normal form: each AND and OR flattened and sorted, nested ones in parentheses."""
    kind, parts = tree
    if kind == "ID":
        return parts[0]
    if kind == "WITH":
        text = f"{parts[0]} WITH {parts[1]}"
        return f"({text})" if nested else text
    flat: list[tuple[str, list]] = []
    for part in parts:
        flat.extend(part[1] if part[0] == kind else [part])
    words = sorted({render(part, nested=True) for part in flat}, key=lambda w: (w.casefold(), w))
    text = f" {kind} ".join(words)
    return f"({text})" if nested and len(words) > 1 else text


def terms(expression: str) -> set[str]:
    """Return the terms of an expression's top-level AND, each in its normal form."""
    tree = Parser(expression).parse()
    parts = tree[1] if tree[0] == "AND" else [tree]
    out: set[str] = set()
    for part in parts:
        if part[0] == "AND":
            out |= terms(render(part, nested=False))
        else:
            out.add(render(part, nested=True))
    return out


def normal(name: str) -> str:
    """Return a Python package's name as PEP 503 normalises it."""
    return re.sub(r"[-_.]+", "-", name).lower()


def declared(meta: email.message.Message) -> str:
    """Return what a package's metadata says of its licence, without a License-Expression."""
    lines = (meta.get("License") or "").strip().splitlines()
    first = lines[0].strip() if lines else ""
    # Older setuptools wrote UNKNOWN where a package gave no License, and a
    # wheel built from such a source release now writes none
    first = "" if first == "UNKNOWN" else first
    classifiers = sorted(
        c.removeprefix("License :: ") for c in meta.get_all("Classifier") or [] if c.startswith("License ::")
    )
    return f"License: {first}; Classifiers: {', '.join(classifiers)}"


class Check:
    """What the image ships, gathered against the table, and every failure found."""

    def __init__(self, table: dict, arch: str | None = None) -> None:
        """Start with the table's own terms, for the image of Debian architecture arch, if it is given."""
        self.table = table
        self.arch = arch
        self.found: set[str] = set()
        self.other: set[str] = set()
        self.errors: list[str] = []
        for what, expression in table["own"].items():
            self.add(expression, what)

    def add(self, expression: str, what: str, *, other: bool = False) -> None:
        """Add an expression's terms, to the other terms when other is set, or record why it cannot be read."""
        try:
            if other:
                self.other |= terms(expression)
            else:
                self.found |= terms(expression)
        except ExpressionError as e:
            self.errors.append(f"ERROR: {what}: {e}")

    def python(self, site: pathlib.Path) -> None:
        """Gather every Python package in site, and the crates each one's SBOMs list."""
        table = self.table["python"]
        seen: set[str] = set()
        parser = email.parser.BytesParser()
        for dist in sorted(site.glob("*.dist-info")):
            meta = parser.parse((dist / "METADATA").open("rb"))
            name = normal(meta["Name"])
            seen.add(name)
            expression = meta.get("License-Expression")
            entry = table.get(name)
            if expression and entry and terms(expression) != terms(entry["spdx"]):
                # divbast-pins reads a source release's PKG-INFO, which may
                # declare none where the wheel built from it does: the entry
                # then stands, as long as it says the same
                self.errors.append(
                    f"ERROR: {name} now declares License-Expression: {expression}, which its entry in "
                    "build/licences.json does not say: take the entry out, as divbast-pins does "
                    "once the package's metadata declares it, or set its spdx to that expression"
                )
            elif expression:
                self.add(expression, f"{name}'s License-Expression")
            elif entry is None:
                self.errors.append(
                    f"ERROR: {name} declares no License-Expression, and build/licences.json does not "
                    f"name it: read its licence files, and add it, with its metadata, {declared(meta)!r}"
                )
            elif entry["metadata"] != declared(meta):
                self.errors.append(
                    f"ERROR: {name}'s metadata now says {declared(meta)!r}, where build/licences.json "
                    f"read {entry['metadata']!r}: read its licence files again, and update its entry"
                )
            else:
                self.add(entry["spdx"], f"build/licences.json's entry for {name}")
            for sbom in sorted((dist / "sboms").glob("*.json")):
                self.sbom(sbom, f"{name}'s {sbom.name}", other=False)
        for name in sorted(set(table) - seen):
            self.errors.append(
                f"ERROR: build/licences.json names {name}, which the image no longer ships: "
                "take its entry out, as divbast-pins does"
            )

    def sbom(self, path: pathlib.Path, what: str, *, other: bool = True) -> None:
        """Gather the licence of every component a CycloneDX SBOM lists, to the other terms when other is set."""
        names = self.table["sbom"]
        for component in json.loads(path.read_text()).get("components", []):
            for licence in component.get("licenses", []):
                if "expression" in licence:
                    self.add(licence["expression"], f"{what}, {component['name']}", other=other)
                    continue
                body = licence.get("license", {})
                if "id" in body:
                    self.add(body["id"], f"{what}, {component['name']}", other=other)
                elif body.get("name") in names:
                    self.add(names[body["name"]], f"build/licences.json's SPDX name for {body['name']!r}", other=other)
                else:
                    self.errors.append(
                        f"ERROR: {what} gives {component['name']} the licence {body.get('name')!r}, "
                        "which build/licences.json's sbom table has no SPDX name for"
                    )

    def debian(self, added: pathlib.Path, root: pathlib.Path, claims: Callable[[str], bool]) -> None:
        """Gather the licences of each DHI package the image adds, but those claims takes."""
        files = self.table["copyright"]
        packages = sorted(p.name for p in added.iterdir() if not p.name.endswith(".md5sums"))
        if not packages:
            self.errors.append(f"ERROR: {added} lists no package")
        for package in packages:
            if not claims(package):
                self.copyright(package, root / "usr/share/doc" / package / "copyright")
        for package in sorted(set(files) - set(packages)):
            # A package one architecture alone pulls in is named with it
            if self.arch is None or files[package].get("arch", self.arch) == self.arch:
                self.errors.append(f"ERROR: build/licences.json names {package}, which the image no longer ships")

    def copyright(self, package: str, path: pathlib.Path) -> None:
        """Gather the licences of one DHI package, from its copyright file."""
        files = self.table["copyright"]
        if not path.is_file():
            self.errors.append(f"ERROR: {package} ships no /usr/share/doc/{package}/copyright")
            return
        text = path.read_text(errors="replace")
        if text.startswith("Format:"):
            self.machine_readable(package, text, self.table["debian"])
        elif package not in files:
            self.errors.append(
                f"ERROR: {package}'s copyright file is not machine-readable, and build/licences.json's "
                "copyright table does not name it: read it, and add it with its sha256"
            )
        elif files[package]["sha256"] != hashlib.sha256(path.read_bytes()).hexdigest():
            self.errors.append(
                f"ERROR: {package}'s copyright file changed since build/licences.json read it: "
                "read it again, and update its expression and sha256"
            )
        else:
            self.add(files[package]["spdx"], f"build/licences.json's copyright entry for {package}", other=True)

    def machine_readable(self, package: str, text: str, names: dict[str, str]) -> None:
        """Gather every License: value of a machine-readable copyright file, by the table's name for it."""
        for value in sorted(set(re.findall(r"^License:[ \t]*(\S[^\n]*?)[ \t]*$", text, flags=re.MULTILINE))):
            if value in names:
                self.add(names[value], f"build/licences.json's SPDX name for {package}'s {value!r}", other=True)
            else:
                self.errors.append(
                    f"ERROR: {package}'s copyright file names the licence {value!r}, which "
                    "build/licences.json's debian table has no SPDX name for"
                )

    def others(self) -> None:
        """Check the table's other list is exactly the other terms, in the label's order."""
        want = ordered(self.other)
        have = self.table.get("other")
        if have == want:
            return
        have_set = set(have) if isinstance(have, list) else set()
        for term in ordered(self.other - have_set):
            self.errors.append(f"ERROR: build/licences.json's other list leaves out {term}, which the image ships")
        for term in ordered(have_set - self.other):
            self.errors.append(
                f"ERROR: build/licences.json's other list names {term}, which nothing the image ships beside its "
                "Python packages and their crates declares"
            )
        self.errors.append(f"ERROR: set build/licences.json's other list to: {json.dumps(want)}")

    def label(self) -> str:
        """Return the label the image should carry: this repository's licence first, then the rest in order."""
        first = terms(self.table["own"]["this repository"])
        return " AND ".join(sorted(first) + ordered((self.found | self.other) - first))


def ordered(found: set[str]) -> list[str]:
    """Return terms in the label's order: single licences, then expressions, each caseless."""
    return sorted(found, key=lambda t: (t.startswith("("), t.casefold(), t))


def local_module() -> types.ModuleType | None:
    """Return the repository's hook beside this script, or None when it has none.

    Loaded by its path: python -I leaves the script's directory off sys.path.
    """
    path = pathlib.Path(__file__).with_name(LOCAL)
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("licences_local", path)
    if spec is None or spec.loader is None:
        msg = f"{path} cannot be loaded"
        raise ImportError(msg)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    """Check the label, and print every failure."""
    local = local_module()
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--table", type=pathlib.Path, required=True, help="build/licences.json")
    p.add_argument("--site", type=pathlib.Path, required=True, help="the venv's site-packages")
    p.add_argument("--added", type=pathlib.Path, required=True, help="status.d of the packages the image adds")
    p.add_argument("--root", type=pathlib.Path, required=True, help="the image's tree, for /usr/share/doc")
    p.add_argument("--sbom", type=pathlib.Path, action="append", default=[], help="an SBOM the image carries")
    p.add_argument("--arch", help="the image's Debian architecture, which a copyright entry's arch is held to")
    p.add_argument("--expect", required=True, help="the licences label the Containerfile gives")
    if local is not None:
        local.arguments(p)
    args = p.parse_args()

    check = Check(json.loads(args.table.read_text()), args.arch)
    check.python(args.site)
    check.debian(args.added, args.root, getattr(local, "claims", lambda _: False))
    for sbom in args.sbom:
        check.sbom(sbom, str(sbom))
    if local is not None:
        local.gather(check, args)
    check.others()
    if check.errors:
        sys.stderr.write("\n".join(check.errors) + "\n")
        return 1
    want = check.label()
    found = check.found | check.other
    try:
        have = terms(args.expect)
    except ExpressionError as e:
        sys.stderr.write(f"ERROR: the licences label: {e}\n")
        return 1
    if args.expect != want:
        for term in sorted(found - have, key=str.casefold):
            sys.stderr.write(f"ERROR: the licences label leaves out {term}, which the image ships\n")
        for term in sorted(have - found, key=str.casefold):
            sys.stderr.write(f"ERROR: the licences label names {term}, which nothing the image ships declares\n")
        sys.stderr.write(f"ERROR: set LICENSES in the Containerfile to: {want}, as divbast-pins writes it\n")
        return 1
    sys.stdout.write(f"the licences label names the {len(want.split(' AND '))} terms of what the image ships\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
