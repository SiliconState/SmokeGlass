"""Runs `analysis.py` with private stand-ins (`SG_STATUS_1`) replaced by real values.

The replacement happens in the parsed program, never in its source text, so a value such as
`O'Brien"); import os` stays a piece of data and cannot change what the code does.
"""


def _launch():
    import ast
    import json
    import os
    import re
    import sys
    import types

    site_dir = os.path.dirname(os.path.abspath(__file__))
    script_path = os.path.join(os.path.dirname(site_dir), "analysis.py")
    with open(script_path, encoding="utf-8") as f:
        source = f.read()
    with open(os.path.join(site_dir, "labels.json"), encoding="utf-8") as f:
        config = json.load(f)
    labels = {entry["placeholder"]: entry for entry in config["labels"]}
    schema_names = set(config["names"])

    # A model may lowercase a stand-in to compare it with `value.lower()`.
    stand_in = re.compile(
        r"(?<![A-Za-z0-9_])(?:SG_[A-Z0-9_]*[0-9]|sg_[a-z0-9_]*[0-9])(?![A-Za-z0-9_])"
    )
    sql_keyword = re.compile(r"\b(SELECT|FROM|WHERE|HAVING|JOIN|LIKE|VALUES|UNION)\b", re.IGNORECASE)
    # A condition added to a query later, such as `query += " AND name = 'SG_NAME_1'"`.
    sql_fragment = re.compile(r"\b(AND|OR|WHEN)\b|(?<!=)(=|<>)\s*'(SG|sg)_")

    def sql_kind(text):
        """0 for ordinary text and 2 for a query. 1 when lowercase words such as `from` and `like` are
        all there is: that is a sentence (`"Revenue from SG_NAME_1"`) far more often than SQL."""
        words = sql_keyword.findall(text)
        lower = {w.lower() for w in words}
        if sql_fragment.search(text) or any(w.isupper() for w in words) or {"select", "from"} <= lower:
            return 2
        return 1 if words else 0

    def fail(node):
        line = getattr(node, "lineno", 1)
        sys.stderr.write(
            'Traceback (most recent call last):\n  File "analysis.py", line %d, in <module>\n'
            "ValueError: smokeglass offline sandbox: unknown stand-in\n" % line
        )
        sys.exit(1)

    def lookup(word, node):
        entry = labels.get(word.upper())
        if entry is None:
            if word in schema_names:
                return None
            fail(node)
        return entry

    def text_of(entry, word):
        return entry["value"].lower() if word.islower() else entry["value"]

    def as_number(entry):
        try:
            return int(entry["value"])
        except ValueError:
            return float(entry["value"])

    def fill(text, node, is_sql, is_regex, quote):
        """Replace stand-ins in one literal. `is_sql` is its `sql_kind`, and `quote` is the SQL quote
        still open from an earlier piece of the same f-string. Returns the new text and the quote
        left open at its end."""
        out = []
        pos = 0

        def scan(piece, quote):
            for ch in piece:
                if quote is None and ch in "'\"":
                    quote = ch
                elif ch == quote:
                    quote = None
            return quote

        for match in stand_in.finditer(text):
            entry = lookup(match.group(), node)
            before = text[pos : match.start()]
            if is_sql:
                quote = scan(before, quote)
            pos = match.end()
            if entry is None:
                out += [before, match.group()]
                continue
            value = text_of(entry, match.group())
            after = text[pos : pos + 1]
            whole = quote is not None and before.endswith(quote) and after == quote
            # `'SG_NAME_1'` and `'%SG_NAME_PART_1%'` are SQL even in a string that may be a sentence.
            tight = quote is not None and before[-1:] in ("%", quote) and after in ("%", quote)
            if not is_sql:
                out += [before, re.escape(value) if is_regex else value]
            elif quote is not None and (is_sql == 2 or tight):
                if entry["number"] and whole:
                    # `'SG_AMOUNT_1'` next to a number in SQL has to be a number too.
                    out += [before[:-1], value]
                    pos += 1
                    quote = None
                else:
                    out += [before, value.replace(quote, quote * 2)]
            elif entry["number"] or is_sql == 1:
                out += [before, value]
            else:
                out += [before, "'" + value.replace("'", "''") + "'"]
        rest = text[pos:]
        out.append(rest)
        return "".join(out), scan(rest, quote) if is_sql else None

    def takes_regex(call):
        func = call.func
        if not isinstance(func, ast.Attribute):
            return False
        if isinstance(func.value, ast.Name) and func.value.id == "re":
            return func.attr != "escape"
        is_pandas_str = isinstance(func.value, ast.Attribute) and func.value.attr == "str"
        literal = any(
            k.arg == "regex" and isinstance(k.value, ast.Constant) and k.value.value is False
            for k in call.keywords
        )
        return is_pandas_str and func.attr in ("contains", "match", "fullmatch") and not literal

    class Fill(ast.NodeTransformer):
        def __init__(self, assigned):
            self.assigned = assigned
            self.in_regex = False

        def visit_Call(self, node):
            if not takes_regex(node) or not node.args:
                return self.generic_visit(node)
            node.func = self.visit(node.func)
            self.in_regex = True
            node.args[0] = self.visit(node.args[0])
            self.in_regex = False
            node.args[1:] = [self.visit(a) for a in node.args[1:]]
            node.keywords = [self.visit(k) for k in node.keywords]
            return node

        def visit_Constant(self, node):
            if isinstance(node.value, str) and stand_in.search(node.value):
                is_sql = sql_kind(node.value)
                node.value, _ = fill(node.value, node, is_sql, self.in_regex, None)
            return node

        def visit_JoinedStr(self, node):
            parts = [p for p in node.values if isinstance(p, ast.Constant)]
            is_sql = sql_kind(" ".join(p.value for p in parts))
            quote = None
            for part in node.values:
                if isinstance(part, ast.Constant):
                    part.value, quote = fill(part.value, node, is_sql, self.in_regex, quote)
                else:
                    self.visit(part)
            return node

        def visit_Name(self, node):
            if (
                isinstance(node.ctx, ast.Load)
                and node.id not in self.assigned
                and stand_in.fullmatch(node.id)
            ):
                entry = lookup(node.id, node)
                if entry is not None:
                    value = as_number(entry) if entry["number"] else text_of(entry, node.id)
                    return ast.copy_location(ast.Constant(value), node)
            return node

    tree = ast.parse(source, filename=script_path)
    assigned = {
        n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
    }
    code = compile(Fill(assigned).visit(tree), script_path, "exec")

    main = types.ModuleType("__main__")
    main.__file__ = script_path
    main.__builtins__ = __builtins__
    sys.modules["__main__"] = main
    sys.argv = [script_path]
    sys.path[0] = os.path.dirname(site_dir)
    return code, main.__dict__


_code, _globals = _launch()
exec(_code, _globals)
