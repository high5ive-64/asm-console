"""Which files need a person's approval to change, shared by guard_edit.py and guard_bash.py.

allowlist.py is the one exception: an edit that only adds to it passes. "Only adds" is judged on the syntax tree, because a
line diff can't tell: extending a one-line set changes a line, and a repeated dict key adds one while replacing a check.
"""
import ast
import os
import re

PROTECTED = re.compile(r"/(backend/asm/(allowlist|scope|security|safe_http|secrets_store)\.py|\.github/workflows/[^/]+"
                       r"|\.claude/hooks/[^/]+\.py|\.claude/settings[^/]*\.json)$", re.IGNORECASE)
# Tables a new stage may extend. The BBOT module, flag and preset lists and FORBIDDEN_BINARIES are left out on purpose.
EXTENDABLE = {"TOOLS", "BBOT_CONFIG_KEYS", "ZAP_CONFIG_KEYS", "BBOT_OUTPUTS", "DIG_TYPES", "GAU_PROVIDERS"}
ADVICE = ("Stop and tell the user the exact change you need and why. They can approve it by starting Claude Code with "
          "ASM_PROTECTED_EDIT_APPROVED=1. Don't set it yourself or make the change another way.")


def is_protected(path):
    return any(PROTECTED.search(p.replace(os.sep, "/")) for p in (path, os.path.realpath(path)))


def _same(a, b):
    return ast.dump(a) == ast.dump(b)


def _name(stmt):
    if isinstance(stmt, (ast.FunctionDef, ast.ClassDef)):
        return stmt.name
    target = stmt.targets[0] if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 else getattr(stmt, "target", None)
    return target.id if isinstance(target, ast.Name) else None


def _keys(node):
    """The dict's values by key, or None if a key repeats (the last would win) or isn't a plain constant."""
    if not isinstance(node, ast.Dict) or not all(isinstance(k, ast.Constant) for k in node.keys):
        return None
    out = {k.value: v for k, v in zip(node.keys, node.values)}
    return out if len(out) == len(node.keys) else None


def _spec_grew(old, new):
    """Two ToolSpec(...) calls that match except that `flags` gained new flags."""
    if _same(old, new):
        return True
    if not (isinstance(old, ast.Call) and isinstance(new, ast.Call)):
        return False
    a, b = ({k.arg: k.value for k in c.keywords} for c in (old, new))
    fa, fb = _keys(a.pop("flags", None)), _keys(b.pop("flags", None))
    return (fa is not None and fb is not None and all(k in fb and _same(v, fb[k]) for k, v in fa.items())
            and _same(old.func, new.func) and not old.args and not new.args
            and a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a))


def _table_grew(old, new):
    if isinstance(old, ast.Set) and isinstance(new, ast.Set):
        return (all(isinstance(e, ast.Constant) for e in new.elts)
                and {e.value for e in old.elts} <= {e.value for e in new.elts})
    a, b = _keys(old), _keys(new)
    return a is not None and b is not None and all(k in b and _spec_grew(v, b[k]) for k, v in a.items())


def only_adds(before, after):
    """True if `after` is `before` plus new entries in the EXTENDABLE tables and new, separately named definitions."""
    try:
        old, new = ast.parse(before), ast.parse(after)
    except SyntaxError:
        return False
    used = {n.id for n in ast.walk(old) if isinstance(n, ast.Name)} | {_name(s) for s in old.body}
    used |= {(a.asname or a.name).split(".")[0] for n in ast.walk(old) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    locked = {n for n in map(_name, old.body) if n and n.isupper()} - EXTENDABLE
    rest = list(old.body)
    for stmt in new.body:
        if rest and _same(rest[0], stmt):
            rest.pop(0)
            continue
        name = _name(stmt)
        if rest and name in EXTENDABLE and name == _name(rest[0]) and type(stmt) is type(rest[0]) and _table_grew(rest[0].value, stmt.value):
            rest.pop(0)
            continue
        # a new helper or constant: it may not reuse any name the file already relies on, or touch a locked list
        if (not isinstance(stmt, (ast.FunctionDef, ast.Assign, ast.AnnAssign)) or name is None or name in used
                or any(isinstance(n, ast.Name) and n.id in locked for n in ast.walk(stmt))):
            return False
    return not rest


def refusal(path, before, after):
    """Why this change needs a person's approval, or None. `before` and `after` are the file's text, None if absent."""
    if not is_protected(path) or before == after:
        return None
    if os.path.realpath(path).lower().endswith("/backend/asm/allowlist.py") and before and after:
        if only_adds(before, after):
            return None
        return (f"{path} may only be added to: new tools, flags, config keys and helpers. This change removes, alters or "
                f"loosens something that is already there. {ADVICE}")
    return f"{path} is a protected file. {ADVICE}"
