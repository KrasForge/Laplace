"""The nightly sweep (#293): laplace.sweep-v1, a list of jobs.

  {"schema": "laplace.sweep-v1",
   "jobs": [{"scenario": "lease", "schedules": 500, "faults": 8},
            {"scenario": "lease", "explore_s": 120}]}

A job's seeds are new every day (the date, or "first_seed"), and printed.
What breaks a rule is shrunk, recorded, and verified; then, where the
environment says so,

  LAPLACE_S3_ENDPOINT, LAPLACE_S3_BUCKET, LAPLACE_S3_REGION (garage),
  LAPLACE_S3_KEY_ID, LAPLACE_S3_SECRET
      the bundle and the transcript are put into an S3 bucket (Garage), named by
      their SHA-256: nothing is ever overwritten with something else;
  LAPLACE_INBOX_URL, LAPLACE_INBOX_SECRET
      a summary with the transcript is posted to a Modulo blueprint's webhook
      (/api/public/blueprints/webhook/REGISTRY/NODE), whose blueprint puts it in
      front of a reviewer. The Idempotency-Key is the transcript's digest.

Files stay in the output directory in any case, and a delivery that fails makes
the run fail.
"""

import datetime
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from . import campaign, sandbox
from .sandbox import SimError

SCHEMA = "laplace.sweep-v1"


def load(path):
    with open(path) as f:
        m = json.load(f)
    keys = {"scenario", "schedules", "faults", "explore_s", "first_seed", "run"}
    if m.get("schema") != SCHEMA or not m.get("jobs"):
        raise SimError(f"{path} is not a {SCHEMA}")
    for j in m["jobs"]:
        if set(j) - keys or "scenario" not in j or ("schedules" in j) == ("explore_s" in j):
            raise SimError(f"{path}: a job has a scenario, and schedules or explore_s: {j}")
    return m


# ---- S3 ----

def signed(method, url, body, key_id, secret, region, now=None):
    """AWS Signature Version 4 headers for a request to S3."""
    u = urllib.parse.urlsplit(url)
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    day, digest = stamp[:8], hashlib.sha256(body).hexdigest()
    head = {"host": u.netloc, "x-amz-content-sha256": digest, "x-amz-date": stamp}
    names = ";".join(sorted(head))
    canonical = "\n".join([method, u.path, u.query, *(f"{k}:{head[k]}" for k in sorted(head)), "", names, digest])
    scope = f"{day}/{region}/s3/aws4_request"
    text = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = ("AWS4" + secret).encode()
    for part in (day, region, "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, text.encode(), hashlib.sha256).hexdigest()
    head.pop("host")
    return {**head, "Authorization": f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={names}, Signature={sig}"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None                      # a secret goes where it was sent, and nowhere else


def _send(req, what, tries=4):
    opener = urllib.request.build_opener(_NoRedirect)
    for i in range(tries):
        try:
            with opener.open(req, timeout=60) as r:
                return r.status
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429 or i == tries - 1:
                raise SimError(f"{what}: HTTP {e.code}") from None
        except OSError as e:
            if i == tries - 1:
                raise SimError(f"{what}: {e}") from None
        time.sleep(2 ** i)


def put(path, env):
    """Upload a file under its SHA-256; its s3:// name."""
    with open(path, "rb") as f:
        body = f.read()
    name = f"laplace/{hashlib.sha256(body).hexdigest()}/{os.path.basename(path)}"
    bucket = env["LAPLACE_S3_BUCKET"]
    url = f"{env['LAPLACE_S3_ENDPOINT'].rstrip('/')}/{bucket}/{urllib.parse.quote(name)}"
    head = signed("PUT", url, body, env["LAPLACE_S3_KEY_ID"], env["LAPLACE_S3_SECRET"], env.get("LAPLACE_S3_REGION", "garage"))
    _send(urllib.request.Request(url, data=body, method="PUT", headers=head), f"upload of {os.path.basename(path)}")
    return f"s3://{bucket}/{name}"


def post(t, where, env):
    v = t["violation"]
    body = {"source": "laplace", "kind": "dst-violation",
            "title": f"{t['scenario']['name']}: {v['oracle']} broken: {v['text']}",
            "faults": [f"{s['when']}: {s['do']}" for s in t["steps"]],
            "files": where, "transcript": t}
    req = urllib.request.Request(env["LAPLACE_INBOX_URL"], data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Idempotency-Key": t["digest"],
                                          "X-Webhook-Secret": env["LAPLACE_INBOX_SECRET"]})
    _send(req, "the inbox")


def deliver(t, path, env, log):
    files = [path] + ([os.path.join(os.path.dirname(path), t["bundle"]["file"])] if "bundle" in t else [])
    where = []
    if env.get("LAPLACE_S3_ENDPOINT"):
        where = [put(f, env) for f in files]
        log("  uploaded " + ", ".join(where))
    if env.get("LAPLACE_INBOX_URL"):
        post(t, where, env)
        log("  in the reviewer's inbox")


def run(manifest, out, pool, jobs, kernel=None, env=os.environ, log=print):
    """All jobs; how many failed, or had something to report."""
    failed = 0
    for j in load(manifest)["jobs"]:
        scn = sandbox.Scenario.load(j["scenario"])
        if "run" in j:
            scn = scn.variant(run=j["run"])
        first = j.get("first_seed", datetime.date.today().toordinal() * 100000)
        if "schedules" in j:
            r = campaign.sweep(scn, range(first, first + j["schedules"]), j.get("faults", 8), pool, kernel=kernel)
            log(f"{scn.name}: seeds {first}-{first + j['schedules'] - 1}, {r['virtual_s']:.0f} virtual seconds in "
                f"{r['wall_s']:.1f}s: {len(r['broken'])} broke a rule")
        else:
            r = campaign.explore(scn, first, j["explore_s"], jobs, kernel=kernel)
            log(f"{scn.name}: explored from seed {first}, {r['runs']} runs from {r['states']} states: "
                f"{len(r['broken'])} broke a rule")
        failed += bool(r["broken"])
        for seed, steps, v in campaign.one_of_each(r["broken"]):
            try:
                t, path = campaign.keep(scn, seed, steps, v, out, pool, kernel=kernel)
                log(f"  {v['oracle']}: {t['violation']['text']}\n" + "\n".join(f"    {s['when']}: {s['do']}" for s in t["steps"]))
                deliver(t, path, env, log)
            except SimError as e:
                log(f"  NOT DELIVERED: {e}")
    return failed
