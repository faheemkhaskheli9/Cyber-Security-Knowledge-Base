"""Self-test for kb.py: parsing, index, search quality, abstention and export.

Run:  python3 test_kb.py [-v]   (stdlib only, also in CI)
search_eval.json holds questions in a user's words with the topics that answer
them; an empty list means out of scope, so search must return no strong match.
Ranking has been tuned on these questions: use the score to catch regressions,
not as a claim about quality.
"""
import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

import kb

MIN_RECALL_AT_5, MIN_MRR = 0.9, 0.7
SAMPLE = """# Sample Topic

## What
A **sample** topic. It has [a link](https://example.com/x). Third sentence that is long enough to be dropped from it.

## Why it matters
Because.

## Attacks
| Attack | How |
|---|---|
| Alpha | text |

| ID | Name |
|---|---|
| API1 | Broken things |

### Beta
- **Gamma:** text

```sh
## not a heading
```

## References
- <https://example.org/a>, https://example.org/b.
"""


def run(*argv):
    """(exit code, stdout, stderr) of the command line."""
    out, err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = kb.main(list(argv))
    out.flush()
    return code, out.buffer.getvalue().decode("utf-8"), err.getvalue()


def test_parsing_and_index():
    root = kb.ROOT
    with tempfile.TemporaryDirectory() as tmp:
        kb.ROOT = Path(tmp)
        try:
            topic = kb.ROOT / "kb/03-application/sample-topic.md"
            topic.parent.mkdir(parents=True)
            topic.write_text(SAMPLE, encoding="utf-8")
            recs = kb.records()
            assert [r["section"] for r in recs] == ["What", "Why it matters", "Attacks", "References"], recs
            assert recs[2]["covers"] == ["Alpha", "API1 Broken things", "Beta", "Gamma"], recs[2]["covers"]
            assert recs[0]["sources"] == ["https://example.org/a", "https://example.org/b"], recs[0]["sources"]
            assert recs[1]["anchor"] == "why-it-matters" and SAMPLE.split("\n")[recs[1]["line"] - 1] == "## Why it matters"
            assert recs[0]["summary"].startswith("A sample topic. It has a link."), recs[0]["summary"]
            assert run("index", "--check")[0] == 1, "missing index files must fail --check"
            assert run("index")[0] == 0 and run("index", "--check")[0] == 0
            before = (kb.ROOT / "index.json").read_bytes()
            assert run("index")[0] == 0 and (kb.ROOT / "index.json").read_bytes() == before
            topic.write_text(SAMPLE.replace("Alpha", "Delta"), encoding="utf-8")
            code, _, err = run("index", "--check")
            assert code == 1 and "INDEX.md" in err and (kb.ROOT / "index.json").read_bytes() == before, "--check wrote"
        finally:
            kb.ROOT = root


def test_command_line():
    code, out, _ = run("search", "server-side request forgery", "-n", "2", "--json")
    first = json.loads(out.splitlines()[0])
    assert code == 0 and len(out.splitlines()) == 2
    assert first["topic"] == "server-side-request-forgery" and first["match"] == "strong"
    for name, want in {"cross-site request forgery": "cross-site-request-forgery",
                       "threat modeling": "threat-modeling",
                       "kubernetes security": "kubernetes-security"}.items():
        out = run("search", name, "-n", "1", "--json")[1]
        assert json.loads(out)["topic"] == want, f"a topic's own name must rank it first: {name}"
    code, out, err = run("search", "zzqx", "qqvw")
    assert code == 1 and not out and "no topic" in err
    code, out, _ = run("read", "kb/03-application/server-side-request-forgery.md", "How to verify")
    assert code == 0 and out.count("\n## ") == 1 and "## How to verify" in out
    assert run("read", "server-side-request-forgery")[1].count("\n## ") >= 6
    assert run("read", "no-such-topic")[0] == 1 and run("read", "core-concepts", "no-such-heading")[0] == 1


def test_search_quality():
    recs = kb.records()
    cases = json.loads((kb.ROOT / "search_eval.json").read_text(encoding="utf-8"))
    names = {r["topic"] for r in recs}
    reciprocal, abstained, out_of_scope = [], 0, 0
    for case in cases:
        assert set(case["expect"]) <= names, f"unknown topic in {case}"
        hits = kb.search(case["q"], recs)
        got = [r["topic"] for _, _, r in hits]
        if not case["expect"]:
            out_of_scope += 1
            abstained += all(coverage < kb.STRONG_COVERAGE for _, coverage, _ in hits)
        else:
            reciprocal.append(next((1 / i for i, t in enumerate(got, 1) if t in case["expect"]), 0))
        if "-v" in sys.argv:
            print(f"{case['q']}\n    want {case['expect']}\n    got  {got}")
    recall, mrr = sum(r > 0 for r in reciprocal) / len(reciprocal), sum(reciprocal) / len(reciprocal)
    print(f"kb self-test: {len(cases)} questions, recall@5 {recall:.2f}, MRR {mrr:.2f}, "
          f"no strong match for {abstained}/{out_of_scope} out of scope")
    assert recall >= MIN_RECALL_AT_5 and mrr >= MIN_MRR and abstained == out_of_scope


def test_export():
    code, out, _ = run("export")
    recs = [json.loads(line) for line in out.splitlines()]
    assert code == 0 and recs == kb.records(), "export is not deterministic"
    assert len({r["id"] for r in recs}) == len(recs), "record ids are not unique"
    assert len({r["topic"] for r in recs}) == len({r["path"] for r in recs}), "two files share a name"
    assert all(r["text"] and r["title"] and r["summary"] for r in recs)
    assert all(r["sources"] for r in recs if r["path"] != kb.GLOSSARY)
    print(f"kb self-test: {len(recs)} records from {len(kb.topics(recs))} files, unique ids")


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
    print("kb self-test: OK")
