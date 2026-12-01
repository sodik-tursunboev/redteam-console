"""Parser + path-finder tests (pure, no DB). Run: python tests/test_attackpaths.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
from attackpaths import find_paths  # noqa: E402
from parsers import parse_certipy, parse_sharphound  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")


def check():
    g = parse_sharphound(open(os.path.join(SAMPLES, "sharphound_sample.json"), encoding="utf-8").read())
    assert len(g["nodes"]) == 10, g["nodes"]         # 1 domain + 4 users + 3 groups + 2 computers
    assert len(g["edges"]) == 10, g["edges"]
    da = next(n for n in g["nodes"] if n["name"] == "DOMAIN ADMINS@ACME.TEST")
    assert da["high_value"] is True
    svc = next(n for n in g["nodes"] if n["name"] == "SVC-WEB@ACME.TEST")
    assert svc["props"]["spn"] is True               # Kerberoastable
    etypes = {(e["src"], e["etype"], e["dst"]) for e in g["edges"]}
    assert ("ALICE@ACME.TEST", "MemberOf", "HELP DESK@ACME.TEST") in etypes
    assert ("HELP DESK@ACME.TEST", "GenericAll", "IT ADMINS@ACME.TEST") in etypes
    assert ("WEB01.ACME.TEST", "HasSession", "DAUSER@ACME.TEST") in etypes          # session
    assert ("SVC-WEB@ACME.TEST", "AllowedToAct", "DC01.ACME.TEST") in etypes        # RBCD
    assert ("IT ADMINS@ACME.TEST", "DCSync", "ACME.TEST") in etypes                 # DCSync (derived)
    assert not any(et in ("GetChanges", "GetChangesAll") for _, et, _ in etypes)    # raw rights collapsed

    # certipy ESC1 parser: a critical finding + an edge to Domain Admins
    cp = parse_certipy(open(os.path.join(SAMPLES, "certipy_sample.json"), encoding="utf-8").read())
    assert any(f["severity"] == "critical" and "ESC1" in f["name"] for f in cp["findings"]), cp
    assert {"src": "HELP DESK@ACME.TEST", "dst": "DOMAIN ADMINS@ACME.TEST", "etype": "ADCS-ESC1"} in cp["edges"]

    # path-finder on a tiny hand-built graph
    edges = [("A", "B", "MemberOf"), ("B", "C", "GenericAll"), ("C", "D", "MemberOf"), ("X", "Y", "AdminTo")]
    paths = find_paths(edges, sources=["A", "X"], targets=["D"])
    assert len(paths) == 1, paths                     # X reaches nothing high-value
    assert paths[0]["path"] == ["A", "MemberOf", "B", "GenericAll", "C", "MemberOf", "D"]
    assert paths[0]["length"] == 3

    # end-to-end on the sample: owned ALICE reaches several high-value targets
    edge_tuples = [(e["src"], e["dst"], e["etype"]) for e in g["edges"]]
    hv = [n["name"] for n in g["nodes"] if n["high_value"]]
    p = find_paths(edge_tuples, sources=["ALICE@ACME.TEST"], targets=hv)
    assert any(pp["path"][-1] == "DOMAIN ADMINS@ACME.TEST" and "GenericAll" in pp["path"] for pp in p), p
    assert any(pp["path"][-1] == "ACME.TEST" and "DCSync" in pp["path"] for pp in p), p   # DCSync route

    print("test_attackpaths: all passed")


if __name__ == "__main__":
    check()
