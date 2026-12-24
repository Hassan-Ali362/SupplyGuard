# Examples for rules/python.yml. Deliberately vulnerable; never executed.
import hashlib
import os
import pickle
import subprocess
import tempfile

import requests
import yaml
from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/")
def view(cur, name):
    # ruleid: py-code-injection
    eval(request.args["x"])
    # ok: py-code-injection
    eval("1 + 1")
    # ok: py-code-injection
    eval(int(request.args["x"]))

    # ruleid: py-command-injection
    subprocess.run("ping " + name, shell=True)
    # ruleid: py-command-injection
    os.system(f"ping {name}")
    # ok: py-command-injection
    subprocess.run(["ping", name])
    # ok: py-command-injection
    subprocess.run("ls | wc -l", shell=True)

    # ruleid: py-sql-injection
    cur.execute(f"SELECT * FROM t WHERE id = {name}")
    # ruleid: py-sql-injection
    cur.execute("SELECT * FROM t WHERE id = '%s'" % name)
    # ruleid: py-sql-injection
    cur.execute("SELECT * FROM t WHERE id = " + name)
    # ruleid: py-sql-injection
    cur.execute("SELECT * FROM t WHERE id = {}".format(name))
    # ok: py-sql-injection
    cur.execute("SELECT * FROM t WHERE id = %s", (name,))

    # ruleid: py-path-traversal
    open("files/" + request.args["name"])
    # ok: py-path-traversal
    open("files/readme.txt")

    # ruleid: py-ssrf
    requests.get(request.args.get("url"))
    # ok: py-ssrf
    requests.get("https://api.example.com", params=request.args)

    # ruleid: py-template-injection
    render_template_string("Hello " + request.args["name"])
    # ok: py-template-injection
    render_template_string("Hello {{ name }}", name=request.args["name"])


# ruleid: py-insecure-deserialization
pickle.loads(data)
# ok: py-insecure-deserialization
pickle.dumps(data)

# ruleid: py-unsafe-yaml-load
yaml.load(data, Loader=yaml.Loader)
# ruleid: py-unsafe-yaml-load
yaml.load(data)
# ok: py-unsafe-yaml-load
yaml.load(data, Loader=yaml.SafeLoader)
# ok: py-unsafe-yaml-load
yaml.safe_load(data)

# ruleid: py-tls-verification-disabled
requests.get("https://example.com", verify=False)
# ok: py-tls-verification-disabled
requests.get("https://example.com")

# ruleid: py-weak-hash
hashlib.md5(data)
# ok: py-weak-hash
hashlib.md5(data, usedforsecurity=False)
# ok: py-weak-hash
hashlib.sha256(data)

# ruleid: py-insecure-temp-file
tempfile.mktemp()
# ok: py-insecure-temp-file
tempfile.mkstemp()

# ruleid: py-flask-debug
app.run(debug=True)
# ok: py-flask-debug
app.run()
