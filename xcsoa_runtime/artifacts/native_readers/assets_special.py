"""Narrow native selectors for editable theory, source, specifications and published databases."""
import ast
import re
import sqlite3

from .assets import LIMIT, sha


def text_span(raw, start, stop):
    lines=raw.decode("utf-8-sig").splitlines(keepends=True)
    if not 1<=start<=stop<=len(lines) or stop-start>=200:
        raise ValueError("line interval")
    selected="".join(lines[start-1:stop])
    return {"line_start_1":start,"line_stop_inclusive":stop,"version":sha(raw),
            "source_span_sha256":sha(selected.encode()),"line_count":len(lines),
            "excerpt":selected[:1200],"truncated":len(selected)>1200}


def python_declaration(raw, name):
    if len(raw)>LIMIT:raise ValueError("source budget")
    tree=ast.parse(raw.decode("utf-8"))
    found=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name==name]
    if len(found)!=1:return {"state":"NEED_SOURCE","missing":["unique function"]}
    n=found[0]
    return {"state":"PASS","kind":"source_declaration","name":name,"arguments":ast.unparse(n.args),
            "version":sha(raw),"function_span":[n.lineno,n.end_lineno],
            "docstring_span":[n.body[0].lineno,n.body[0].end_lineno] if ast.get_docstring(n) else None,
            "dependencies":[i.lineno for i in tree.body if isinstance(i,(ast.Import,ast.ImportFrom))],
            "execution":"NOT_RUN"}


def proof_block(raw,name):
    lines=raw.decode("utf8").splitlines()
    pattern=re.compile(r"^\s*(?:lemma|theorem|corollary)\s+"+re.escape(name)+r"(?=\s|\[|:)")
    locs=[i for i,s in enumerate(lines) if pattern.match(s)]
    if len(locs)!=1:return {"state":"NEED_SOURCE","missing":["theory declaration"]}
    first=locs[0]
    # Explicitly narrow acceptance: single-line 'using … by …' or 'by …' proof.
    stop=next((i for i in range(first+1,min(len(lines),first+40)) if re.match(r'^\s*(?:using\b.*\sby\s|by\s)',lines[i])),None)
    if stop is None or any(re.match(r'^\s*(lemma|theorem|corollary)\s',s) for s in lines[first+1:stop]):
        return {"state":"NEED_SOURCE","missing":["bounded one-line proof termination"]}
    block=text_span(raw,first+1,stop+1)
    imports=[{"line":i+1,"literal":s.strip()} for i,s in enumerate(lines[:first]) if s.strip().startswith("imports ")]
    return dict(block,state="PASS",kind="theorem_with_proof",imports=imports,kernel_build="NOT_RUN")


def pdg_metadata(raw, key):
    if key not in {"edition","schema_version","producer","data_release_timestamp","license"}:
        raise ValueError("unsupported metadata field")
    if len(raw)>LIMIT or not raw.startswith(b"SQLite format 3\x00"):
        raise ValueError("database budget or signature")
    with sqlite3.connect(":memory:") as con:
        con.deserialize(raw)
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON")
        schema=con.execute("SELECT type FROM sqlite_master WHERE name='pdginfo'").fetchall()
        if schema!=[("table",)]:
            raise ValueError("expected physical pdginfo table")
        budget=[100]
        def step():
            budget[0]-=1
            return budget[0]<=0
        con.set_progress_handler(step,1000)
        rows=con.execute("SELECT id,name,value FROM pdginfo WHERE name=? LIMIT 2",(key,)).fetchall()
    if len(rows)!=1:return {"state":"NEED_SOURCE","missing":["unique metadata"]}
    id_,name,value=rows[0]
    return {"state":"PASS","table":"pdginfo","row_id":id_,"name":name,"value":value,"version":sha(raw)}
