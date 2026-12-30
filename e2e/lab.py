#!/usr/bin/env python3
"""A small internet made of Linux network namespaces, for end-to-end tests.

  203.0.113.0/24 "internet":  ctl1 .10  ctl2 .11  relay3 .12  ctldb .15  idp .20  hub .40
     natA .101  home office    alice 192.168.1.2, bob 192.168.1.3
     natB .102  symmetric NAT  agent 192.168.2.2 (no privileges, user space)
     natC .103  data center    gw1 10.10.0.2, gw2 10.10.0.3, router 10.10.0.4,
                               db .10, web1 .11, api .12, web2 .13,
                               shop .14 (MySQL), crm .15 (MariaDB),
                               a Kubernetes cluster .16, office .17 (RDP),
                               ops .18 (VNC)

All credentials are generated here and are synthetic. Needs root.
usage: lab.py up | down
"""
import base64
import concurrent.futures
import json
import os
import pathlib
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from textwrap import indent

ROOT = pathlib.Path(__file__).resolve().parent
RUN = pathlib.Path(os.environ.get("LAB_DIR", "/tmp/lockdown-lab"))
BIN = ROOT.parent / "bin" / "lockdown"
PG = sorted(pathlib.Path("/usr/lib/postgresql").glob("*/bin"))[-1]
DEX = os.environ.get("DEX_BIN", "/opt/dex-bin")
RANGE, DNS = [], "198.18.0.53"
if os.environ.get("LAB_RANGE") == "old":  # networks from before 0.1.2
    RANGE, DNS = ["--range", "100.64.0.0/10"], "100.100.100.53"
TAILSCALE = pathlib.Path(os.environ.get("TAILSCALE_BIN", "/opt/tailscale"))  # tailscale, tailscaled, derper, headscale
DEXWEB = os.environ.get("DEX_WEB", "/opt/dex-web")
PASS = "synthetic passphrase for the lab"
AGENT_UID = "12345"
MYSQL = pathlib.Path(os.environ.get("MYSQL_ROOT", "/opt/mysql84"))  # the unpacked mysql:8.4 image
S3 = pathlib.Path("/opt/versitygw")

INET = {"ctl1": 10, "ctl2": 11, "relay3": 12, "ctldb": 15, "idp": 20, "phone": 30, "hub": 40}
SITES = {
    "natA": (101, "192.168.1", {"alice": 2, "bob": 3}),
    "natB": (102, "192.168.2", {"agent": 2}),
    "natC": (103, "10.10.0", {"gw1": 2, "gw2": 3, "router": 4, "db": 10, "web1": 11, "api": 12, "web2": 13, "shop": 14, "crm": 15, "office": 17, "ops": 18}),
}


def sh(cmd, ns=None, check=True, **kw):
    if ns:
        cmd = ["ip", "netns", "exec", ns] + (["sh", "-c", cmd] if isinstance(cmd, str) else [str(c) for c in cmd])
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise RuntimeError(f"failed: {cmd}\n{r.stdout}{r.stderr}")
    return r


LOCK = threading.RLock()


def pids():
    p = RUN / "pids.json"
    return json.loads(p.read_text()) if p.exists() else {}


def start(name, ns, cmd, uid=None, env=None, cwd=None):
    log = open(RUN / "log" / f"{name}.log", "a")
    full = ["ip", "netns", "exec", ns]
    if uid:
        full += ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", "--no-new-privs", "--bounding-set=-all", "--inh-caps=-all"]
    p = subprocess.Popen(full + [str(c) for c in cmd], stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True,
                         env=dict(os.environ, **(env or {})), cwd=cwd)
    with LOCK:
        (RUN / "pids.json").write_text(json.dumps(pids() | {name: p.pid}))
    return p


def stop(name, sig=signal.SIGKILL):
    d = pids()
    pid = d.pop(name, None)
    if pid:
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            pass
        (RUN / "pids.json").write_text(json.dumps(d))


def wait(what, f, timeout=20.0, step=0.1):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = f()
            if last:
                return last
        except Exception as e:  # noqa: BLE001 - polled until it works
            last = e
        time.sleep(step)
    raise SystemExit(f"timeout waiting for {what}: {last}")


def network():
    ns = ["inet"] + list(INET) + list(SITES) + [h for s in SITES.values() for h in s[2]]
    for n in ns:
        sh(f"ip netns add {n} && ip -n {n} link set lo up")
    sh("ip -n inet link add br0 type bridge && ip -n inet link set br0 up")

    def plug(host, bridge_ns, br, ip, gw=None, dev="eth0"):
        v = f"v{host}"[:12]
        sh(f"ip -n {bridge_ns} link add {v} type veth peer name {dev} netns {host} && ip -n {bridge_ns} link set {v} master {br} up")
        sh(f"ip -n {host} addr add {ip}/24 dev {dev} && ip -n {host} link set {dev} up")
        if gw:
            sh(f"ip -n {host} route add default via {gw}")

    for h, i in INET.items():
        plug(h, "inet", "br0", f"203.0.113.{i}")
    for nat, (wan, lan, hosts) in SITES.items():
        plug(nat, "inet", "br0", f"203.0.113.{wan}", dev="wan")
        sh(f"ip -n {nat} link add br0 type bridge && ip -n {nat} addr add {lan}.1/24 dev br0 && ip -n {nat} link set br0 up")
        sh("sysctl -qw net.ipv4.ip_forward=1", ns=nat)
        # natB gives every destination its own random port, which defeats hole punching.
        rnd = "random,fully-random" if nat == "natB" else ""
        # The phone page of gw1 is reachable from the internet, like behind a firewall rule.
        page = nat == "natC"
        rules = f"""table ip nat {{
  chain incoming {{
    type nat hook prerouting priority -100
    {'iifname "wan" tcp dport 443 dnat to 10.10.0.2' if page else ''}
  }}
  chain outgoing {{
    type nat hook postrouting priority 100
    oifname "wan" masquerade {rnd}
  }}
}}
table ip filter {{
  chain forwarding {{
    type filter hook forward priority 0; policy drop;
    iifname "br0" accept
    ct state established,related accept
    {'iifname "wan" ip daddr 10.10.0.2 tcp dport 443 accept' if page else ''}
  }}
  chain incoming {{
    type filter hook input priority 0; policy accept;
    iifname "wan" ct state new drop
  }}
}}
"""
        subprocess.run(["ip", "netns", "exec", nat, "nft", "-f", "-"], input=rules, text=True, check=True)
        for h, i in hosts.items():
            plug(h, nat, "br0", f"{lan}.{i}", gw=f"{lan}.1")
    for h in ("alice", "bob", "phone"):
        d = pathlib.Path(f"/etc/netns/{h}")
        d.mkdir(parents=True, exist_ok=True)
        if h != "phone":
            (d / "resolv.conf").write_text(f"nameserver {DNS}\nsearch acme.internal\n")
        (d / "hosts").write_text(f"127.0.0.1 localhost\n::1 localhost\n203.0.113.103 {PHONE}\n")


PHONE = "approve.acme.test"


def phone_cert():
    """A certificate for the phone page, from a private CA."""
    c = RUN / "secret/phone"
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -keyout {c}-ca.key -out {c}-ca.crt -subj /CN=lab-phone-ca")
    sh(f"openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout {c}.key -out {c}.csr -subj /CN={PHONE}")
    pathlib.Path(f"{c}.ext").write_text(f"subjectAltName=DNS:{PHONE}\nextendedKeyUsage=serverAuth\n")
    sh(f"openssl x509 -req -in {c}.csr -CA {c}-ca.crt -CAkey {c}-ca.key -CAcreateserial -days 3 -extfile {c}.ext -out {c}.crt")
    return pathlib.Path(f"{c}-ca.crt").read_text()


def postgres(name, ns, ip):
    d = RUN / name
    d.mkdir()
    sh(f"chown postgres {d}")
    run = ["setpriv", "--reuid=postgres", "--regid=postgres", "--clear-groups"]
    sh(run + [str(PG / "initdb"), "-D", str(d / "data"), "-U", "postgres", "--auth=scram-sha-256", f"--pwfile={RUN}/secret/{name}", "--no-sync"], cwd="/tmp")
    with open(d / "data" / "pg_hba.conf", "a") as f:
        f.write("host all all 0.0.0.0/0 scram-sha-256\n")
    start(name, ns, run + [PG / "postgres", "-D", d / "data", "-h", ip, "-k", d, "-c", "log_statement=all", "-c", "fsync=off"], cwd="/tmp")
    wait(name, lambda: sh(run + [str(PG / "pg_isready"), "-h", ip], ns=ns, check=False).returncode == 0)


def psql(ns, ip, pw, sql, db="postgres"):
    return sh(["env", f"PGPASSWORD={pw}", "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-h", ip, "-U", "postgres", "-d", db, "-c", sql], ns=ns)


def mysql(name, ip):
    """MySQL 8.4 with TLS from its own CA."""
    d = MYSQL / "var/lab"
    shutil.rmtree(d, ignore_errors=True)
    run = ["chroot", MYSQL, "mysqld", "--no-defaults", "--user=mysql", "--datadir=/var/lab/data", "--innodb-redo-log-capacity=8M"]
    d.mkdir()
    sh(f"chmod 777 {d}")
    (MYSQL / "etc/resolv.conf").write_text(f"nameserver {DNS}\nsearch acme.internal\n")  # for its client
    c = RUN / "secret" / name
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -keyout {c}.key -out {c}.pem -subj /CN={name} -addext subjectAltName=IP:{ip}")
    for x in ("key", "pem"):
        shutil.copy(f"{c}.{x}", d / f"tls.{x}")
        (d / f"tls.{x}").chmod(0o644)
    (d / "init.sql").write_text(f"""ALTER USER root@localhost IDENTIFIED BY '{(RUN / 'secret' / name).read_text()}';
RENAME USER root@localhost TO root@'%';
CREATE DATABASE shop;
CREATE TABLE shop.orders (id int primary key, item varchar(40), note blob);
INSERT INTO shop.orders WITH RECURSIVE g AS (SELECT 1 n UNION ALL SELECT n+1 FROM g WHERE n < 1000) SELECT n, concat('item ', n), NULL FROM g;
""")
    sh([*run, "--initialize-insecure"])
    start(name, name, [*run, f"--bind-address={ip}", "--mysqlx=OFF", "--socket=/var/lab/sock", "--pid-file=/var/lab/pid", "--init-file=/var/lab/init.sql", "--general-log=1", "--general-log-file=/var/lab/general.log",
                       "--ssl-cert=/var/lab/tls.pem", "--ssl-key=/var/lab/tls.key", "--require-secure-transport=ON", "--skip-log-bin", "--skip-name-resolve"])
    return pathlib.Path(f"{c}.pem").read_text()


def mariadb(name, ip):
    d = RUN / name
    d.mkdir()
    sh(f"chown mysql {d}")
    sh(["mariadb-install-db", "--no-defaults", "--user=mysql", f"--datadir={d}/data", "--auth-root-authentication-method=normal", "--skip-test-db"])
    (d / "init.sql").write_text(f"""CREATE USER root@'%' IDENTIFIED BY '{(RUN / 'secret' / name).read_text()}';
GRANT ALL ON *.* TO root@'%' WITH GRANT OPTION;
DROP USER root@localhost;
CREATE DATABASE crm;
CREATE TABLE crm.people (id int primary key, name varchar(40));
INSERT INTO crm.people VALUES (1, 'Person One'), (2, 'Person Two');
""")
    start(name, name, ["mariadbd", "--no-defaults", "--user=mysql", f"--datadir={d}/data", f"--bind-address={ip}", f"--socket={d}/sock", f"--pid-file={d}/pid", f"--init-file={d}/init.sql",
                       "--general-log=1", f"--general-log-file={d}/general.log", "--skip-name-resolve"])


KIND = os.environ.get("KIND_BIN", "/opt/kind/kind")
KUBECTL = os.environ.get("KUBECTL", "/opt/k8s/kubectl")
KIND_CONF = """
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
kubeadmConfigPatches:
- |
  kind: ClusterConfiguration
  apiServer: {certSANs: [%s, localhost]}
- |
  kind: KubeletConfiguration
  failCgroupV1: false
- |
  kind: InitConfiguration
  nodeRegistration: {ignorePreflightErrors: [SystemVerification]}
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri"]
    restrict_oom_score_adj = true
  [plugins."io.containerd.cri.v1.runtime"]
    restrict_oom_score_adj = true
"""
WORKLOAD = """
apiVersion: v1
kind: Namespace
metadata: {name: %(ns)s}
---
apiVersion: v1
kind: Secret
metadata: {name: api-key, namespace: %(ns)s}
stringData: {key: synthetic-%(ns)s-key}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: %(ns)s}
spec:
  replicas: 1
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
      - name: web
        image: busybox:1.37
        imagePullPolicy: Never
        command: [sh, -c, 'mkdir /w; echo "hello from %(ns)s" > /w/index.html; httpd -h /w -p 8000; i=0; while true; do i=$((i+1)); echo "request $i served"; sleep 1; done']
"""


def kube(*args, **kw):
    """kubectl as the cluster's own admin, past Lockdown."""
    return sh([KUBECTL, "--kubeconfig", RUN / "secret/kube.admin", *args], **kw)


def cluster(ip):
    """A real cluster in a container, attached to the data center network."""
    (RUN / "kind.yaml").write_text(KIND_CONF % ip)
    sh([KIND, "create", "cluster", "--name", "lockdown-lab", "--image", "kindest/node:v1.36.1", "--config", RUN / "kind.yaml", "--kubeconfig", RUN / "secret/kube.admin"], timeout=120)
    pid = sh("docker inspect -f '{{.State.Pid}}' lockdown-lab-control-plane").stdout.strip()
    sh(f"ip -n natC link add vkube type veth peer name lab0 && ip -n natC link set vkube master br0 up && ip -n natC link set lab0 netns {pid}")
    sh(f"nsenter -t {pid} -n sh -c 'ip addr add {ip}/24 dev lab0 && ip link set lab0 up'")
    sh("docker save --platform linux/amd64 busybox:1.37 | docker exec -i lockdown-lab-control-plane ctr -n k8s.io images import --platform linux/amd64 -")
    for ns in ("shop", "billing"):
        kube("apply", "-f", "-", input=WORKLOAD % {"ns": ns})
    return base64.b64decode(json.loads(kube("config", "view", "--raw", "-o", "json").stdout)["clusters"][0]["cluster"]["certificate-authority-data"]).decode()


def sshd(ns, ip, logins, ca=None, key=None):
    d = RUN / f"sshd-{ns}"
    d.mkdir()
    sh(f"ssh-keygen -q -t ed25519 -N '' -f {d}/host")
    os.makedirs("/run/sshd", exist_ok=True)
    conf = f"""Port 22
ListenAddress {ip}
HostKey {d}/host
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PidFile {d}/pid
LogLevel VERBOSE
StrictModes no
Subsystem sftp internal-sftp
"""
    if ca:
        (d / "ca.pub").write_text(ca)
        conf += f"TrustedUserCAKeys {d}/ca.pub\nAuthorizedKeysFile none\n"
    if key:
        conf += "AuthorizedKeysFile .ssh/authorized_keys\n"
    (d / "conf").write_text(conf)
    for u in logins:
        sh(f"id {u} >/dev/null 2>&1 || useradd -m -s /bin/bash {u}; usermod -p '*' {u}")
        if key:
            sh(f"install -d -m 700 -o {u} /home/{u}/.ssh && echo '{key}' > /home/{u}/.ssh/authorized_keys && chown {u} /home/{u}/.ssh/authorized_keys && chmod 600 /home/{u}/.ssh/authorized_keys")
    start(f"sshd-{ns}", ns, ["/usr/sbin/sshd", "-D", "-e", "-f", d / "conf"])
    return (d / "host.pub").read_text().strip()


def desk_password(name):
    return (RUN / "secret" / name).read_text()[:8]  # VNC looks at eight characters only


def session(ns, display):
    """A small desktop with a window to type into."""
    e = {"DISPLAY": display, "HOME": str(RUN / ns), "XAUTHORITY": str(RUN / ns / "xauth")}
    # A killed server leaves its socket behind, so only an answer counts.
    wait(f"display {display}", lambda: sh(["xsetroot", "-solid", "#24425f"], ns=ns, env={**os.environ, **e}, check=False).returncode == 0)
    start(ns + "-wm", ns, ["icewm"], env=e)
    start(ns + "-term", ns, ["xterm", "-geometry", "84x18+70+70", "-fa", "DejaVu Sans Mono", "-fs", "11", "-bg", "#10141b", "-fg", "#dfe6ee", "-title", "Console", "-e", "env", "-i", "TERM=xterm", f"HOME={RUN}/{ns}", "PS1=desk$ ", "sh"], env=e)


def certificate(name, ip, *more):
    c = RUN / "secret" / name
    sh(f"openssl req -x509 -newkey rsa:2048 -nodes -days 3 -keyout {c}.key -out {c}.crt -subj /CN={name} -addext subjectAltName=IP:{ip}")
    return "sha256:" + sh(f"openssl x509 -in {c}.crt -outform der | sha256sum").stdout.split()[0]


def rdp(name, ip):
    """A desktop served by FreeRDP, with Network Level Authentication."""
    d = RUN / name
    conf = d / ".config/freerdp/shadow"
    conf.mkdir(parents=True)
    pin = certificate(name, ip)
    for x in ("key", "crt"):
        shutil.copy(RUN / "secret" / f"{name}.{x}", conf / f"shadow.{x}")
    pw = (RUN / "secret" / name).read_text()
    h = sh("iconv -t UTF-16LE | openssl dgst -provider legacy -provider default -md4 -r", input=pw).stdout.split()[0]
    (d / "sam").write_text(f"operator:::{h}:::\n")
    start(name + "-x", name, ["Xvfb", ":71", "-screen", "0", "1280x800x24", "-noreset", "-nolisten", "tcp"])
    session(name, ":71")
    e = {"DISPLAY": ":71", "HOME": str(d)}
    start(name + "-nla", name, ["freerdp-shadow-cli3", "/port:3389", f"/bind-address:{ip}", "/sec:nla", f"/sam-file:{d}/sam"], env=e)
    xrdp(name, ip, pw)
    return pin


def xrdp(name, ip, pw):
    """xrdp on port 3390: the older sign-in after TLS, checked by PAM, a new
    desktop for each user, with clipboard and drives."""
    d = RUN / "xrdp"
    d.mkdir()
    if pathlib.Path("/dev/fuse").exists():
        os.chmod("/dev/fuse", 0o666)  # the usual mode, a machine without udev lacks it; for shared folders
    live = pathlib.Path("/proc/net/unix").read_text()
    for n in range(40, 46):  # what killed desktops of an earlier lab left behind uses up the numbers
        for f in (pathlib.Path(f"/tmp/.X11-unix/X{n}"), pathlib.Path(f"/tmp/.X{n}-lock"), *pathlib.Path("/run/xrdp/sockdir").glob(f"xrdp*_{n}")):
            if f"{f}\n" not in live:
                f.unlink(missing_ok=True)
    c = RUN / "secret" / name
    sh("useradd -m -s /bin/sh lab-desk")
    sh("chpasswd", input=f"lab-desk:{pw}")
    wm = d / "wm.sh"
    wm.write_text("""#!/bin/sh
xsetroot -solid '#3d2f5b'
icewm &
exec xterm -geometry 84x18+70+70 -fa 'DejaVu Sans Mono' -fs 11 -title Console -e env PS1='old$ ' sh
""")
    wm.chmod(0o755)
    (d / "sesman.ini").write_text(f"""[Globals]
ListenAddress=127.0.0.1
ListenPort=3350
EnableUserWindowManager=false
DefaultWindowManager={wm}
[Security]
AllowRootLogin=false
MaxLoginRetry=4
[Sessions]
X11DisplayOffset=40
MaxSessions=5
KillDisconnected=false
[Logging]
LogFile={d}/sesman.log
LogLevel=INFO
EnableSyslog=false
[Xvnc]
param=Xvnc
param=-bs
param=-nolisten
param=tcp
param=-localhost
param=-dpi
param=96
[Chansrv]
FuseMountName=drives
""")
    (d / "xrdp.ini").write_text(f"""[Globals]
ini_version=1
fork=true
port=tcp://{ip}:3390
tcp_nodelay=true
security_layer=tls
certificate={c}.crt
key_file={c}.key
ssl_protocols=TLSv1.2, TLSv1.3
autorun=Xvnc
allow_channels=true
max_bpp=32
use_fastpath=both
[Logging]
LogFile={d}/xrdp.log
LogLevel=INFO
EnableSyslog=false
[Channels]
rdpdr=true
cliprdr=true
[Xvnc]
name=Xvnc
lib=libvnc.so
username=ask
password=ask
ip=127.0.0.1
port=-1
""")
    start("sesman", name, ["xrdp-sesman", "--nodaemon", "--config", d / "sesman.ini"])
    start("xrdp", name, ["xrdp", "--nodaemon", "--config", d / "xrdp.ini"])


def vnc(name, ip):
    d = RUN / name
    d.mkdir()
    pin = certificate(name, ip)
    r = subprocess.run(["tigervncpasswd", "-f"], input=desk_password(name).encode() + b"\n", capture_output=True, check=True)
    (d / "passwd").write_bytes(r.stdout)
    start(name + "-x", name, ["Xtigervnc", ":72", "-geometry", "1280x800", "-depth", "24", "-rfbport", "5900", "-interface", ip, "-SecurityTypes", "X509Vnc", "-PasswordFile", d / "passwd",
                              "-X509Key", RUN / f"secret/{name}.key", "-X509Cert", RUN / f"secret/{name}.crt", "-desktop", "Operations"])
    session(name, ":72")
    return pin


def idp():
    d = RUN / "idp"
    d.mkdir()
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -keyout {d}/k.pem -out {d}/c.pem -subj /CN=idp -addext subjectAltName=IP:203.0.113.20")
    h = "$2a$10$4vU4xY2jVSZ9GPltdtYGqOOjkKyaCl.UfPu3F5lQGvG1BR2Hgwf9W"  # "synthetic-pass"
    (d / "conf.yaml").write_text(json.dumps({
        "issuer": "https://203.0.113.20:5556", "storage": {"type": "memory"},
        "web": {"https": "203.0.113.20:5556", "tlsCert": f"{d}/c.pem", "tlsKey": f"{d}/k.pem"},
        "frontend": {"dir": DEXWEB}, "oauth2": {"skipApprovalScreen": True},
        "staticClients": [{"id": "lockdown", "name": "Lockdown", "public": True, "redirectURIs": ["http://127.0.0.1:7777/callback"]},
                          {"id": "lockdown-agents", "name": "Assistants", "secret": "synthetic-client-secret", "redirectURIs": ["https://203.0.113.40/callback"]}],
        "enablePasswordDB": True,
        "staticPasswords": [{"email": f"{u}@acme.test", "hash": h, "username": u, "userID": u, "groups": []} for u in ("alice", "bob", "dora")]}))
    start("idp", "idp", [DEX, "serve", d / "conf.yaml"])
    return (d / "c.pem").read_text()


POLICY = """
control: [{c1}, {c2}]
relays:
  - {{url: {c1}, stun: "203.0.113.10:3478"}}
  - {{url: {c2}, stun: "203.0.113.11:3478"}}
  - {{url: {r3}, stun: "203.0.113.12:3478"}}
offline_max: 1h
oidc:
  issuer: https://203.0.113.20:5556
  client_id: lockdown
  max_age: 8h
  redirect_port: 7777
  ca: |
{idp_ca}
groups:
  sre: [alice@acme.test, bob@acme.test]
  leads: [bob@acme.test]
auditors:
  - {{user: bob@acme.test, recipient: {auditor}}}
resources:
  - name: orders-db
    type: postgres
    gateway: tag:gw
    upstream: 10.10.0.10:5432
    database: orders
    secret: orders-admin
    tls: {{mode: "off"}}
    profiles:
      read: {{grants: ["GRANT pg_read_all_data TO {{{{role}}}}"]}}
      write: {{grants: ["GRANT pg_read_all_data, pg_write_all_data TO {{{{role}}}}"]}}
    approval: {{by: ["group:leads"], max_window: 30m}}
    limits: {{rows: 500}}
  - name: shop-db
    type: mysql
    gateway: tag:gw
    upstream: 10.10.0.14:3306
    database: shop
    secret: shop-admin
    tls:
      mode: verify
      ca: |
{shop_ca}
    profiles:
      read: {{grants: ["GRANT SELECT ON shop.* TO {{{{role}}}}"]}}
      write: {{grants: ["GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO {{{{role}}}}"]}}
    approval: {{by: ["group:leads"], max_window: 30m}}
    limits: {{rows: 500}}
  - name: crm-db
    type: mysql
    gateway: tag:gw
    upstream: 10.10.0.15:3306
    database: crm
    secret: crm-admin
    tls: {{mode: "off"}}
    profiles:
      read: {{grants: ["GRANT SELECT ON crm.* TO {{{{role}}}}"]}}
  - name: cluster
    type: kubernetes
    gateway: tag:gw
    upstream: https://10.10.0.16:6443
    secret: k8s-token
    tls:
      ca: |
{kube_ca}
    approval: {{by: ["group:leads"], max_window: 30m, per_request: true}}
  - name: web1
    type: ssh
    gateway: tag:gw
    upstream: 10.10.0.11:22
    host_key: "{web1_key}"
    logins: [lab-deploy, root]
    secret: ssh-ca
    approval: {{by: ["group:leads"]}}
  - name: web2
    type: ssh
    gateway: tag:gw
    upstream: 10.10.0.13:22
    host_key: "{web2_key}"
    logins: [lab-legacy]
    secret: web2-key
  - name: office-pc
    type: rdp
    gateway: tag:gw
    upstream: 10.10.0.17:3389
    host_key: {office_pin}
    secret: office-login
  - name: old-pc
    type: rdp
    gateway: tag:gw
    upstream: 10.10.0.17:3390
    host_key: {office_pin}
    secret: old-login
  - name: ops-desk
    type: vnc
    gateway: tag:gw
    upstream: 10.10.0.18:5900
    host_key: {ops_pin}
    secret: ops-login
    approval: {{by: ["group:leads"]}}
  - name: tickets
    type: http
    gateway: tag:gw
    upstream: http://10.10.0.12:8080
    tls: {{mode: "off"}}
    secret: tickets-token
    inject: {{header: Authorization, format: "Bearer {{{{secret}}}}"}}
    approval: {{by: ["group:sre"], per_request: true}}
  - name: tickets-mcp
    type: mcp
    gateway: tag:gw
    upstream: http://10.10.0.12:8080
    tls: {{mode: "off"}}
    secret: tickets-token
    inject: {{header: Authorization, format: "Bearer {{{{secret}}}}"}}
  - name: api-raw
    type: tcp
    gateway: tag:gw
    port: 8080
    upstream: 10.10.0.12:8080
secrets:
  - {{name: orders-admin, kind: postgres, gateway: "tag:gw", resource: orders-db}}
  - {{name: ssh-ca, kind: ssh-ca, gateway: "tag:gw"}}
  - {{name: shop-admin, kind: mysql, gateway: "tag:gw", resource: shop-db}}
  - {{name: crm-admin, kind: mysql, gateway: "tag:gw", resource: crm-db}}
  - {{name: k8s-token, kind: token, gateway: "tag:gw"}}
  - {{name: web2-key, kind: ssh-key, gateway: "tag:gw", resource: web2}}
  - {{name: tickets-token, kind: token, gateway: "tag:gw"}}
  - {{name: office-login, kind: password, gateway: "tag:gw"}}
  - {{name: old-login, kind: password, gateway: "tag:gw"}}
  - {{name: ops-login, kind: password, gateway: "tag:gw"}}
phones:
  - host: approve.acme.test
    gateway: "tag:gw"
    ca: |
{phone_ca}
routes:
  - {{name: datacenter, cidr: 10.10.0.0/24, via: "tag:router"}}
  - {{name: internet, cidr: 0.0.0.0/0, via: "tag:router"}}
cedar: |
  // Humans
  @id("sre-ssh") permit (principal in Group::"sre", action in Action::"ssh", resource == Resource::"web1")
  when {{ context.login == "lab-deploy" }};
  @id("root-needs-sso-and-approval") permit (principal in Group::"sre", action in Action::"ssh", resource == Resource::"web1")
  when {{ context.login == "root" && context.sso && context.approved }};
  @id("sre-legacy-ssh") permit (principal in Group::"sre", action in Action::"ssh", resource == Resource::"web2");
  @id("sre-db-read") permit (principal in Group::"sre", action == Action::"db:read", resource == Resource::"orders-db");
  @id("db-write-approved") permit (principal in Group::"sre", action == Action::"db:write", resource == Resource::"orders-db")
  when {{ context.approved }};
  @id("sre-shop-read") permit (principal in Group::"sre", action == Action::"db:read", resource == Resource::"shop-db");
  @id("sre-crm-read") permit (principal in Group::"sre", action == Action::"db:read", resource == Resource::"crm-db");
  @id("shop-write-approved") permit (principal in Group::"sre", action == Action::"db:write", resource == Resource::"shop-db")
  when {{ context.approved }};
  @id("sre-cluster-read") permit (principal in Group::"sre", action == Action::"k8s:read", resource == Resource::"cluster");
  @id("sre-cluster-work") permit (principal in Group::"sre", action in [Action::"k8s:exec", Action::"k8s:connect"], resource == Resource::"cluster")
  when {{ context.namespace == "shop" }};
  @id("sre-cluster-write") permit (principal in Group::"sre", action == Action::"k8s:write", resource == Resource::"cluster")
  when {{ context.namespace == "shop" && context.approved }};
  @id("bot-cluster-read") permit (principal == Agent::"triage-bot", action == Action::"k8s:read", resource == Resource::"cluster")
  when {{ context.task && context.namespace == "shop" }};
  @id("sre-office") permit (principal in Group::"sre", action in [Action::"desktop:view", Action::"desktop:control"], resource == Resource::"office-pc");
  @id("sre-old-pc") permit (principal in Group::"sre", action in [Action::"desktop:view", Action::"desktop:control"], resource == Resource::"old-pc");
  @id("leads-old-pc") permit (principal in Group::"leads", action in Action::"desktop", resource == Resource::"old-pc");
  @id("sre-ops-watch") permit (principal in Group::"sre", action == Action::"desktop:view", resource == Resource::"ops-desk");
  @id("sre-ops-control") permit (principal in Group::"sre", action == Action::"desktop:control", resource == Resource::"ops-desk")
  when {{ context.approved }};
  @id("sre-tickets") permit (principal in Group::"sre", action in Action::"http", resource == Resource::"tickets");
  @id("sre-mcp") permit (principal in Group::"sre", action in Action::"mcp", resource == Resource::"tickets-mcp");
  @id("leads-vault") permit (principal in Group::"leads", action in [Action::"reveal", Action::"rotate"], resource is Secret);
  @id("leads-end-sessions") permit (principal in Group::"leads", action == Action::"session:end", resource is Resource);
  @id("leads-raw") permit (principal in Group::"leads", action == Action::"tcp:connect", resource == Resource::"api-raw");
  @id("ping") permit (principal is User, action == Action::"connect", resource is Host) when {{ context.proto == "icmp" }};
  @id("alice-iperf") permit (principal == User::"alice@acme.test", action == Action::"connect", resource == Host::"bob-pc")
  when {{ context.port == 5201 }};
  @id("route-web") permit (principal in Group::"leads", action == Action::"connect", resource == Route::"datacenter")
  when {{ context.port == 8080 }};

  @id("exit") permit (principal in Group::"leads", action == Action::"connect", resource == Route::"internet");

  // The triage agent: only with a live task, never destructive without a human.
  @id("bot-read") permit (principal == Agent::"triage-bot", action in [Action::"db:read", Action::"http:read", Action::"mcp:list"], resource)
  when {{ context.task }};
  @id("bot-ticket-write") permit (principal == Agent::"triage-bot", action == Action::"http:write", resource == Resource::"tickets")
  when {{ context.task && context.approved }};
  @id("bot-ssh") permit (principal == Agent::"triage-bot", action == Action::"ssh:exec", resource == Resource::"web1")
  when {{ context.task && context.login == "lab-deploy" && context.simple && context.command like "uptime*" }};
  @id("bot-tools") permit (principal == Agent::"triage-bot", action == Action::"mcp:call", resource == Resource::"tickets-mcp")
  when {{ context.task && context.tool == "search" }};
  @id("bot-reveal-mistake") permit (principal == Agent::"triage-bot", action == Action::"reveal", resource);
tests:
  - {{as: alice@acme.test, action: "db:write", resource: orders-db, expect: approval}}
  - {{as: mallory@evil.test, action: "db:read", resource: orders-db, expect: deny}}
  - {{as: "agent:triage-bot@alice@acme.test", action: "db:read", resource: orders-db, expect: task}}
  - {{as: "agent:triage-bot@alice@acme.test", action: "db:write", resource: orders-db, with: {{task: true, approved: true}}, expect: deny}}
  - {{as: "agent:triage-bot@nobody@acme.test", action: "db:read", resource: orders-db, with: {{task: true}}, expect: deny}}
"""


def ld(*args, ns="ctl1", check=True, **kw):
    return sh([BIN, *args], ns=ns, check=check, **kw)


def admin(*args, check=True, prog=None):
    return sh([prog or BIN, "admin", *args, "--admin-dir", RUN / "net/admin", "--passphrase-file", RUN / "secret/pass"], ns="ctl1", check=check)


def invite(name, *args):
    p = RUN / "secret" / f"{name}.token"
    p.write_text(admin("invite", *args).stdout.strip())
    p.chmod(0o644 if name == "agent" else 0o600)
    return p


NODES = {
    "gw1": ("gw1", ["--phone-listen", ":443", "--phone-cert", RUN / "secret/phone.crt", "--phone-key", RUN / "secret/phone.key", "--metrics", "127.0.0.1:9101"]), "gw2": ("gw2", ["--userspace"]), "router": ("router", []), "alice": ("alice", ["--accept-routes"]), "bob": ("bob", ["--accept-routes"]),
    "agent": ("agent", ["--userspace", "--proxy", "127.0.0.1:1080"]),
}


def node(name, *more, prog=None):
    ns, extra = NODES[name]
    names = {"alice": "alice-pc", "bob": "bob-pc", "agent": "triage-bot", "dorabot": "dora-bot", "one": "assist-one", "two": "assist-two"}
    d = RUN / "node" / name
    if not d.exists():
        d.mkdir(parents=True)
        if name == "agent":
            sh(f"chown {AGENT_UID} {d}")
            d.chmod(0o700)
    start(name, ns, [prog or BIN, "up", "--dir", d, "--name", names.get(name, name), "--token-file", RUN / f"secret/{name}.token",
                     "--passphrase-file", RUN / "secret/pass", *extra, *more], uid=AGENT_UID if name == "agent" else None, env={"HOME": "/tmp"})


def control(n, prog=None, *more):
    start(f"ctl{n}", f"ctl{n}", [prog or BIN, "control", "--dir", RUN / "net/server", "--listen", ":8443", "--db-file", RUN / "secret/ctldb.url", *more])


def idp_groups(email, *groups):
    """Changes the groups of a person at the identity provider."""
    f = RUN / "idp/conf.yaml"
    c = json.loads(f.read_text())
    next(p for p in c["staticPasswords"] if p["email"] == email)["groups"] = list(groups)
    f.write_text(json.dumps(c))
    stop("idp")
    start("idp", "idp", [DEX, "serve", f])
    wait("idp", lambda: sh("curl -sk --noproxy '*' https://203.0.113.20:5556/.well-known/openid-configuration", ns="idp", check=False).stdout)


def tailscale(*hosts):
    """The real Tailscale client on people's laptops, with headscale as its server."""
    d = RUN / "tailscale"
    d.mkdir()
    (d / "derp.yaml").write_text("regions:\n  900: {regionid: 900, regioncode: none, regionname: none, nodes: [{name: a, regionid: 900, hostname: 203.0.113.20, ipv4: 203.0.113.20, derpport: 3443, stunport: 3478, insecurefortests: true}]}\n")
    start("derper", "idp", [TAILSCALE / "derper", "-a", "203.0.113.20:3443", "-http-port", "-1", "-c", d / "derper.key", "-certmode", "manual", "-certdir", d, "-hostname", "203.0.113.20"])
    (d / "conf.yaml").write_text(json.dumps({
        "server_url": "http://203.0.113.20:8081", "listen_addr": "203.0.113.20:8081", "metrics_listen_addr": "", "grpc_listen_addr": "127.0.0.1:50443",
        "noise": {"private_key_path": str(d / "noise.key")}, "prefixes": {"v4": "100.64.0.0/10", "v6": "fd7a:115c:a1e0::/48", "allocation": "random"},
        "derp": {"server": {"enabled": False}, "urls": [], "paths": [str(d / "derp.yaml")], "auto_update_enabled": False}, "disable_check_updates": True,
        "database": {"type": "sqlite", "sqlite": {"path": str(d / "db.sqlite")}}, "dns": {"magic_dns": False, "override_local_dns": False, "base_domain": "ts.test", "nameservers": {"global": []}},
        "policy": {"mode": "file", "path": ""}, "unix_socket": str(d / "hs.sock"), "unix_socket_permission": "0700", "log": {"level": "info", "format": "text"}}))
    hs = lambda *a: sh([TAILSCALE / "headscale", "-c", d / "conf.yaml", *a], ns="idp").stdout
    start("headscale", "idp", [TAILSCALE / "headscale", "-c", d / "conf.yaml", "serve"])
    wait("headscale", lambda: sh(["curl", "-s", "--noproxy", "*", "http://203.0.113.20:8081/health"], ns="idp", check=False).returncode == 0)
    hs("users", "create", "lab")
    key = json.loads(hs("preauthkeys", "create", "--user", "1", "--reusable", "-o", "json"))["key"]
    for h in hosts:
        start(f"tailscaled-{h}", h, [TAILSCALE / "tailscaled", "--tun=tailscale0", "--statedir", d / h, "--socket", d / f"{h}.sock", "--port", "0"], env={"TS_NO_LOGS_NO_SUPPORT": "true"})
        wait("tailscaled", (d / f"{h}.sock").exists)
        ts(h, "up", "--login-server", "http://203.0.113.20:8081", "--auth-key", key, "--hostname", h, "--accept-dns=false", "--timeout", "30s")


def ts(host, *a, check=True):
    return sh([TAILSCALE / "tailscale", "--socket", RUN / "tailscale" / f"{host}.sock", *a], ns=host, check=check)


STORES = {"bao": ("ghcr.io/openbao/openbao:2.7.4", "bao"), "vault": ("hashicorp/vault:2.2.3", "vault")}


def store(product, again=False):
    """A real server with its own CA, storage on disk and one key to unseal it."""
    image, name = STORES[product]
    exe, d = pathlib.Path("/opt/lab-stores") / name, RUN / product
    if not exe.exists():
        exe.parent.mkdir(exist_ok=True)
        sh("docker rm -f lockdown-store", check=False)
        sh(f"docker create --name lockdown-store {image}")
        path = sh(f"docker run --rm --entrypoint sh {image} -c 'command -v {name}'").stdout.strip()
        sh(f"docker cp -L lockdown-store:{path} {exe}")
        sh("docker rm lockdown-store")
    if not again:
        (d / "data").mkdir(parents=True)
        sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -keyout {d}/ca.key -out {d}/ca.pem -subj /CN=store-ca")
        sh(f"openssl req -x509 -CA {d}/ca.pem -CAkey {d}/ca.key -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -keyout {d}/key.pem -out {d}/cert.pem -subj /CN=store -addext subjectAltName=IP:10.10.0.18 -addext basicConstraints=critical,CA:FALSE")
        (d / "conf.hcl").write_text(f"""
storage "raft" {{ path = "{d}/data"  node_id = "one" }}
listener "tcp" {{ address = "10.10.0.18:8200"  tls_cert_file = "{d}/cert.pem"  tls_key_file = "{d}/key.pem" }}
api_addr = "https://10.10.0.18:8200"
cluster_addr = "https://10.10.0.18:8201"
disable_mlock = true
""")
    start("store", "ops", [exe, "server", "-config", d / "conf.hcl"])
    wait("the store", lambda: "Initialized" in bao(product, "status").stdout)
    if not again:
        x = json.loads(bao(product, "operator", "init", "-key-shares=1", "-key-threshold=1", "-format=json").stdout)
        (d / "root").write_text(x["root_token"])
        (d / "unseal").write_text(x["unseal_keys_b64"][0])
    bao(product, "operator", "unseal", (d / "unseal").read_text())
    wait("the store", lambda: bao(product, "secrets", "list").returncode == 0)
    return d


def bao(product, *a, sh_file=None):
    """The store's own command line, as its admin."""
    d, exe = RUN / product, pathlib.Path("/opt/lab-stores") / product
    env = [f"{p}_{k}={v}" for p in ("BAO", "VAULT") for k, v in (("ADDR", "https://10.10.0.18:8200"), ("CACERT", d / "ca.pem"), ("TOKEN", (d / "root").read_text() if (d / "root").exists() else ""))]
    if sh_file:  # its commands are written for bao
        (d / "bin").mkdir(exist_ok=True)
        if not (d / "bin/bao").exists():
            (d / "bin/bao").symlink_to(exe)
        return sh(["env", *env, f"PATH={d}/bin:{os.environ['PATH']}", "sh", "-e", sh_file], ns="ops", check=False)
    return sh(["env", *env, exe, *a], ns="ops", check=False)


def azure():
    """The stand-in for Entra and Azure Key Vault, see azure_standin.py."""
    d = RUN / "azure"
    if not (d / "ca.pem").exists():
        d.mkdir()
        sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -keyout {d}/ca.key -out {d}/ca.pem -subj /CN=azure-ca -addext keyUsage=critical,keyCertSign")
        sh(f"openssl req -x509 -CA {d}/ca.pem -CAkey {d}/ca.key -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -keyout {d}/key.pem -out {d}/cert.pem -subj /CN=azure -addext subjectAltName=IP:10.10.0.18 -addext basicConstraints=critical,CA:FALSE")
    start("azure", "ops", [sys.executable, "-u", ROOT / "azure_standin.py", "serve", d, "10.10.0.18"])
    wait("the stand-in", lambda: sh("curl -sk -o /dev/null https://10.10.0.18:8444/", ns="ops", check=False).returncode == 0)
    return d


def bucket():
    """S3 storage with versions and object lock: the Versity gateway, an independent implementation."""
    if not S3.exists():
        sh("docker rm -f lockdown-s3", check=False)
        sh("docker create --name lockdown-s3 versity/versitygw:v1.12.0")
        sh(f"docker cp lockdown-s3:/usr/local/bin/versitygw {S3}")
        sh("docker rm lockdown-s3")
    for d in ("s3", "s3-versions"):
        (RUN / d).mkdir()
    (RUN / "secret/s3").write_text(f"lab-{secrets.token_hex(6)}\n{secrets.token_hex(20)}\n")
    k, x = (RUN / "secret/s3").read_text().split()
    start("s3", "ctldb", [S3, "--port", "203.0.113.15:7070", "posix", "--versioning-dir", RUN / "s3-versions", RUN / "s3"], env={"ROOT_ACCESS_KEY": k, "ROOT_SECRET_KEY": x})
    wait("s3", lambda: s3("PUT", "/recordings", "-H", "x-amz-bucket-object-lock-enabled: true").startswith("200"))


def s3(method, path, *more):
    """A request with the key of the bucket's owner. Returns the status and the answer."""
    k, x = (RUN / "secret/s3").read_text().split()
    r = sh(["curl", "-s", "--noproxy", "*", "-m", "10", "-X", method, "--aws-sigv4", "aws:amz:us-east-1:s3", "--user", f"{k}:{x}", "-w", "\n%{http_code}", *more, f"http://203.0.113.15:7070{path}"], ns="ctldb", check=False)
    body, _, code = r.stdout.rpartition("\n")
    return f"{code} {body}"


def status(name):
    r = ld("status", "--dir", RUN / "node" / name, "--json", ns=NODES[name][0])
    return json.loads(r.stdout)


def up():
    down()
    for n in ("dora", "dorabot"):  # devices that a test added to the lab before
        NODES.pop(n, None)
    for d in ("log", "secret", "node"):
        (RUN / d).mkdir(parents=True)
    RUN.chmod(0o755)
    (RUN / "secret/pass").write_text(PASS)
    for s in ("ctldb", "db", "shop", "crm", "office", "ops", "tickets-token"):
        (RUN / "secret" / s).write_text(secrets.token_hex(16))
        (RUN / "secret" / s).chmod(0o644)
    network()
    pool = concurrent.futures.ThreadPoolExecutor()
    shop, crm = pool.submit(mysql, "shop", "10.10.0.14"), pool.submit(mariadb, "crm", "10.10.0.15")
    kube_ca = pool.submit(cluster, "10.10.0.16")
    office, ops = pool.submit(rdp, "office", "10.10.0.17"), pool.submit(vnc, "ops", "10.10.0.18")
    postgres("ctldb", "ctldb", "203.0.113.15")
    pw = (RUN / "secret/ctldb").read_text()
    psql("ctldb", "203.0.113.15", pw, "CREATE DATABASE lockdown")
    (RUN / "secret/ctldb.url").write_text(f"postgres://postgres:{pw}@203.0.113.15:5432/lockdown?sslmode=disable")
    postgres("db", "db", "10.10.0.10")
    dbpw = (RUN / "secret/db").read_text()
    psql("db", "10.10.0.10", dbpw, "CREATE DATABASE orders")
    psql("db", "10.10.0.10", dbpw, "CREATE TABLE orders (id int primary key, item text); INSERT INTO orders SELECT g, 'item '||g FROM generate_series(1,1000) g", "orders")
    sh(f"ssh-keygen -q -t ed25519 -N '' -f {RUN}/secret/ca && ssh-keygen -q -t ed25519 -N '' -f {RUN}/secret/web2")
    web1 = sshd("web1", "10.10.0.11", ["lab-deploy"], ca=(RUN / "secret/ca.pub").read_text())
    web2 = sshd("web2", "10.10.0.13", ["lab-legacy"], key=(RUN / "secret/web2.pub").read_text().strip())
    start("api", "api", [sys.executable, "-I", ROOT / "target_api.py", "10.10.0.12", RUN / "secret/tickets-token"])
    ca = idp()
    phone_ca = phone_cert()

    shop_ca = shop.result()
    crm.result()

    ld("init", "--dir", RUN / "net", "--name", "acme", "--admin", "root@acme.test", "--url", "https://203.0.113.10:8443", *RANGE, "--passphrase-file", RUN / "secret/pass")
    c1 = json.loads((RUN / "net/admin/admin.json").read_text())["control"][0]
    c2 = c1.replace(".10:", ".11:")
    control(1)
    control(2)
    wait("control servers", lambda: all(sh(f"curl -sk --noproxy '*' https://203.0.113.{10+i}:8443/readyz", ns="ctl1", check=False).stdout == "ready\n" for i in (0, 1)))
    invite("relay3", "--kind", "relay", "--name", "relay3")
    start("relay3", "relay3", [BIN, "relay", "--dir", RUN / "node/relay3", "--token-file", RUN / "secret/relay3.token"])
    pin = wait("relay pin", lambda: [w for w in (RUN / "log/relay3.log").read_text().split() if w.startswith("pin=")])[0][4:]
    auditor = ld("keygen", "--out", RUN / "secret/auditor.key", "--passphrase-file", RUN / "secret/pass").stdout.strip()
    (RUN / "policy.yaml").write_text(POLICY.format(c1=c1, c2=c2, r3=f"https://203.0.113.12:8443#{pin}", auditor=auditor, web1_key=web1, office_pin=office.result(), ops_pin=ops.result(), web2_key=web2,
                                                   idp_ca=indent(ca.strip(), "    "), phone_ca=indent(phone_ca.strip(), "      "), kube_ca=indent(kube_ca.result().strip(), "        "), shop_ca=indent(shop_ca.strip(), "        ")))
    print(admin("policy", "apply", RUN / "policy.yaml").stdout, end="")
    for g in ("gw1", "gw2"):
        invite(g, "--kind", "gateway", "--name", g, "--tags", "tag:gw")
    invite("router", "--kind", "service", "--name", "router", "--tags", "tag:router")
    invite("alice", "--user", "alice@acme.test")
    invite("bob", "--user", "bob@acme.test")
    invite("agent", "--kind", "agent", "--name", "triage-bot", "--user", "alice@acme.test")
    for n in NODES:
        node(n)
    for n in NODES:
        wait(f"node {n}", lambda: status(n)["Link"]["ok"])
    wait("gateways enrolled", lambda: admin("nodes").stdout.count("gateway") == 2)
    (RUN / "secret/db.pw").write_text(dbpw)
    admin("secret", "put", "orders-admin", "--username", "postgres", "--value-file", RUN / "secret/db.pw")
    for x in ("shop", "crm"):
        wait(x, lambda: sh(f"nc -z 10.10.0.{14 if x == 'shop' else 15} 3306", ns="gw1", check=False).returncode == 0)
        admin("secret", "put", x + "-admin", "--username", "root", "--value-file", RUN / "secret" / x)
    (RUN / "secret/ops.vnc").write_text(desk_password("ops"))
    for x, u, f in (("office", "operator", "office"), ("old", "lab-desk", "office"), ("ops", "", "ops.vnc")):
        admin("secret", "put", x + "-login", *(["--username", u] if u else []), "--value-file", RUN / "secret" / f)
    kube("apply", "-f", "-", input=ld("admin", "kube-setup", RUN / "policy.yaml").stdout)
    tok = wait("service account token", lambda: base64.b64decode(kube("-n", "lockdown", "get", "secret", "gateway", "-o", "jsonpath={.data.token}").stdout).decode())
    (RUN / "secret/k8s-token").write_text(tok)
    admin("secret", "put", "k8s-token", "--value-file", RUN / "secret/k8s-token")
    admin("secret", "put", "ssh-ca", "--value-file", RUN / "secret/ca")
    admin("secret", "put", "web2-key", "--value-file", RUN / "secret/web2")
    admin("secret", "put", "tickets-token", "--value-file", RUN / "secret/tickets-token")
    print("lab is up:", RUN)


def down():
    for n in list(pids()):
        stop(n)
    sh("docker rm -f -v lockdown-lab-control-plane", check=False)
    time.sleep(0.2)
    for n in ["inet"] + list(INET) + list(SITES) + [h for s in SITES.values() for h in s[2]]:
        sh(f"ip netns del {n}", check=False)
        shutil.rmtree(f"/etc/netns/{n}", ignore_errors=True)
    sh("pkill -KILL -u lab-desk", check=False)
    sh("pkill -KILL -u lab-owner", check=False)
    for u in ("lab-deploy", "lab-legacy", "lab-desk", "lab-owner"):
        sh(f"userdel -r {u}", check=False)
    shutil.rmtree(RUN, ignore_errors=True)


if __name__ == "__main__":
    {"up": up, "down": down}[sys.argv[1]]()
