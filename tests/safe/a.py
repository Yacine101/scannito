"""Docs mention os.system(cmd) and eval(x)."""
import subprocess, yaml, hashlib
from flask import request

def f(cur):
    n = request.args.get("n")
    cur.execute("SELECT * FROM t WHERE n=%s", (n,))
    i = int(request.args["i"])
    cur.execute("SELECT * FROM t WHERE id=%d" % i)
    subprocess.run(["ls", "-l"], check=True)
    yaml.safe_load(n)
    yaml.load(n, Loader=yaml.SafeLoader)
    hashlib.sha256(b"x")
    return html.escape("<b>" + n)

def g(n):
    open(n)
    re.compile(n)
