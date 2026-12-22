import os, pickle, subprocess, yaml, requests, hashlib, random
from flask import Flask, request
app = Flask(__name__)

@app.route("/u/<name>")
def user(name):
    cur.execute("SELECT * FROM u WHERE n='%s'" % name)  # EXPECT CWE-89
    cur.execute(f"SELECT * FROM u WHERE n='{name}'")  # EXPECT CWE-89
    os.system("ping " + request.args.get("host"))  # EXPECT CWE-78
    subprocess.run("ls " + name, shell=True)  # EXPECT CWE-78
    data = request.get_data()
    obj = pickle.loads(data)  # EXPECT CWE-502
    cfg = yaml.load(data)  # EXPECT CWE-502
    r = requests.get(request.args["url"], verify=False)  # EXPECT CWE-918 EXPECT CWE-295
    open("/data/" + name)  # EXPECT CWE-22
    hashlib.md5(data)  # EXPECT CWE-328
    token = random.randint(0, 9)  # EXPECT CWE-338
    return "<h1>" + name + "</h1>"  # EXPECT CWE-79

eval(expr)  # EXPECT CWE-95
app.run(debug=True)  # EXPECT CWE-489
def typed():
    q: str = request.args["q"]
    os.system(q)  # EXPECT CWE-78
