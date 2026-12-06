"""The parsing arm: resolve what a name actually refers to.

The cheap arm matches the text of a line, which has two consequences it cannot
escape. It misses `from ... import rsa as _pk` followed by
`_pk.generate_private_key(...)`, because the algorithm is never spelled at the
call site. And it fires on a comment describing a call that was deleted,
because a comment is text too.

This arm parses the file instead. Python gets a real AST through the standard
library, so aliases resolve and comments are not in the tree at all. JavaScript
gets comment stripping and then the same patterns as the cheap arm, which is
honest but is not an AST, and is recorded as such in the README rather than
dressed up.
"""
import ast
import json
import pathlib
import re

from scan_grep import Finding, scan_text as grep_scan_text

RULES_DIR = pathlib.Path(__file__).resolve().parent.parent / "rules"


def _load():
    d = json.loads((RULES_DIR / "qualified_names.json").read_text())
    literals = {k.lower(): v for k, v in d["_string_literal_arguments"].items()
                if not k.startswith("_")}
    return d["python"], literals


QUALIFIED, STRING_ARGS = _load()


def _match_prefix(dotted):
    """Longest declared path that this name sits under.

    Declaring cryptography...asymmetric.rsa covers rsa.generate_private_key and
    rsa.RSAPrivateKey without enumerating every member, which is what keeps the
    rules file a list of modules rather than a list of API calls.
    """
    best = None
    for key, family in QUALIFIED.items():
        if dotted == key or dotted.startswith(key + "."):
            if best is None or len(key) > len(best[0]):
                best = (key, family)
    return best[1] if best else None


def _dotted_parts(node):
    """Flatten an attribute chain, innermost name first. None if the base is
    not a plain name, as in f().attr, which cannot be resolved statically."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        parts.reverse()
        return parts
    return None


class _Walker(ast.NodeVisitor):
    def __init__(self, path_label):
        self.path = path_label
        self.symbols = {}       # local name -> qualified dotted path
        self.shadowed = {}      # local name -> line it was rebound at
        self.hits = {}          # (line, family) -> Finding

    # -- recording -------------------------------------------------------
    def _add(self, line, family, kind, confidence="high"):
        key = (line, family)
        if key not in self.hits:
            self.hits[key] = Finding(
                path=self.path, line=line, family=family,
                confidence=confidence, kind=kind, evidence="", arm="ast")

    # -- imports ---------------------------------------------------------
    def visit_Import(self, node):
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            target = alias.name
            self.symbols[local] = target
            fam = _match_prefix(target)
            if fam:
                self._add(node.lineno, fam, "import")
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.level:          # a relative import leaves the package unknown
            self.generic_visit(node)
            return
        module = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue
            full = "%s.%s" % (module, alias.name) if module else alias.name
            self.symbols[alias.asname or alias.name] = full
            fam = _match_prefix(full)
            if fam:
                self._add(node.lineno, fam, "import")
        self.generic_visit(node)

    # -- shadowing -------------------------------------------------------
    def visit_Assign(self, node):
        """`rsa = "our billing service"` rebinds the name, so later uses of it
        are not the algorithm. Recorded rather than ignored, because treating a
        rebound name as a module is exactly the false positive this arm exists
        to avoid.

        One exception, and it is not a corner case. This idiom is everywhere:

            try:
                from cryptography.hazmat.primitives.asymmetric import x25519
            except ImportError:
                x25519 = None

        Treating that as a rebind made the parser blind to every later use of
        an optionally imported module. It silently lost real X25519 usage in
        paramiko's own test suite, which is how it was found. An assignment of
        a bare None declares the module might be absent, not that the name now
        means something else.
        """
        if isinstance(node.value, ast.Constant) and node.value.value is None:
            self.generic_visit(node)
            return
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in self.symbols:
                self.shadowed.setdefault(target.id, node.lineno)
        self.generic_visit(node)

    # -- uses ------------------------------------------------------------
    def _resolve(self, node):
        parts = _dotted_parts(node)
        if not parts:
            return None
        root = parts[0]
        if root not in self.symbols:
            return None
        shadow_line = self.shadowed.get(root)
        if shadow_line is not None and getattr(node, "lineno", 0) > shadow_line:
            return None
        return ".".join([self.symbols[root]] + parts[1:])

    def visit_Attribute(self, node):
        """Match the longest chain and then stop descending it.

        Walking into the base name after a match reported ec.ECDH() as both
        ECDH and ECDSA on the same line: the chain resolved to key agreement,
        then the bare `ec` underneath it resolved to the signature module. Two
        algorithms from one call, one of them wrong. A chain that does not
        match is still walked, because something inside it may.
        """
        dotted = self._resolve(node)
        if dotted:
            fam = _match_prefix(dotted)
            if fam:
                self._add(node.lineno, fam, "call")
                return
        self.generic_visit(node)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Store):
            return
        dotted = self._resolve(node)
        if dotted:
            fam = _match_prefix(dotted)
            if fam:
                self._add(node.lineno, fam, "call")

    def visit_Call(self, node):
        """String-named algorithms, but only as call arguments.

        PyJWT takes algorithm="RS256". A docstring containing RS256 is also a
        string constant, so matching every constant would reintroduce the cheap
        arm's worst failure. Restricting to call arguments is the whole point.
        """
        for arg in list(node.args) + [kw.value for kw in node.keywords]:
            for const, lineno in self._constants(arg):
                fam = STRING_ARGS.get(const.lower())
                if fam:
                    self._add(lineno, fam, "literal")
        self.generic_visit(node)

    @staticmethod
    def _constants(node):
        """String constants with the line each one actually sits on.

        A multi-line tuple has a single lineno, so using it reported every
        algorithm name in paramiko's MAC list on the tuple's opening line. The
        element's own lineno is the line somebody would open the file to.
        """
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [(node.value, node.lineno)]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [(e.value, e.lineno) for e in node.elts
                    if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return []

    def visit_List(self, node):
        self._collection(node)

    def visit_Tuple(self, node):
        self._collection(node)

    def visit_Set(self, node):
        self._collection(node)

    def _collection(self, node):
        """A list or tuple of algorithm names, which is how protocols are
        negotiated. paramiko picks its MACs from a tuple containing
        "hmac-sha1", which is neither a call argument nor a qualified name, so
        restricting string matching to call arguments missed it entirely.

        This stays safe because matching is exact: "RS256-lookalike" in the
        corpus does not equal "rs256", so a lookalike string still scores as
        the false positive it is.
        """
        for const, lineno in self._constants(node):
            fam = STRING_ARGS.get(const.lower())
            if fam:
                self._add(lineno, fam, "literal")
        self.generic_visit(node)


# JavaScript: not an AST. Comments are removed and the cheap arm's patterns are
# then applied to what is left. This fixes comment false positives without
# claiming a parser, because the algorithm in JS usually sits inside a string
# literal that must be preserved.
_JS_BLOCK = re.compile(r"/\*.*?\*/", re.S)


def _strip_js_comments(text):
    """Blank out comments while preserving line numbers and string contents."""
    text = _JS_BLOCK.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    out = []
    for line in text.split("\n"):
        in_s = None
        esc = False
        cut = None
        for i, ch in enumerate(line):
            if esc:
                esc = False
                continue
            if ch == "\\":
                esc = True
                continue
            if in_s:
                if ch == in_s:
                    in_s = None
                continue
            if ch in "\"'`":
                in_s = ch
                continue
            if ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                cut = i
                break
        out.append(line if cut is None else line[:cut])
    return "\n".join(out)


def scan_text(text, lang, taxonomy, path_label):
    if lang == "python":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            # A file this tool cannot parse is reported as unscanned rather than
            # silently counted as clean.
            return None
        w = _Walker(path_label)
        w.visit(tree)
        lines = text.splitlines()
        for (line, _), f in w.hits.items():
            if 1 <= line <= len(lines):
                f.evidence = lines[line - 1].strip()[:200]
        return list(w.hits.values())

    hits = grep_scan_text(_strip_js_comments(text), lang, taxonomy, path_label)
    for h in hits:
        h.arm = "ast"
    lines = text.splitlines()
    for h in hits:
        if 1 <= h.line <= len(lines):
            h.evidence = lines[h.line - 1].strip()[:200]
    return hits
