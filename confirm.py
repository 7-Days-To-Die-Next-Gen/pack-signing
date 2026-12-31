"""One domain-limited detached proof. This job never fetches a build or runs candidate code."""
import base64
import datetime
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import time

DOMAIN = b"NextGen/gameplay-patch/v1\0"
MAX_RESPONSE = 512 * 1024


def require(condition):
    if not condition:
        raise ValueError("Request rejected")


def field(name, pattern):
    text = os.environ[name]
    require(re.fullmatch(pattern, text, flags=re.ASCII))
    return text


def api(path, body=None):
    # Fixed authority, no proxies, redirects, dynamic commands, tracing or response logs.
    connection = http.client.HTTPSConnection("api.github.com", timeout=15)
    try:
        connection.request("GET" if body is None else "POST", "/repos/" + path,
                           None if body is None else json.dumps({"body": body}), {
                               "User-Agent": "NextGen-Patch",
                               "Accept": "application/vnd.github+json",
                               "Content-Type": "application/json",
                               "Authorization": "Bearer " + os.environ["QUEUE_ISSUES_TOKEN"],
                           })
        response = connection.getresponse()
        require(response.status == (200 if body is None else 201))
        raw = response.read(MAX_RESPONSE + 1)
        require(len(raw) <= MAX_RESPONSE)
        return json.loads(raw)
    finally:
        connection.close()


def latest(repo, issue, author):
    metadata = api(repo)
    require(metadata["private"] is True and metadata["full_name"] == repo)
    ticket = api(issue)
    require(ticket["state"] == "open" and ticket["locked"] is True and
            "pull_request" not in ticket and ticket["comments"] > 0)
    # A new comment from the configured author is required each time. Edits and
    # bot replies never count. Never put a digest or a label in the public dispatch.
    replies = api(issue + "/comments?per_page=1&page=" + str(int(ticket["comments"])))
    require(len(replies) == 1)
    item = replies[0]
    require(str(item["user"]["id"]) == author and item["created_at"] == item["updated_at"])
    sent = datetime.datetime.strptime(item["created_at"], "%Y-%m-%dT%H:%M:%SZ")
    age = time.time() - sent.replace(tzinfo=datetime.timezone.utc).timestamp()
    require(0 <= age < 600)
    match = re.fullmatch(r"modsync-patch-v1 ([a-f0-9]{64})", item["body"])
    require(match is not None)
    return int(item["id"]), bytes.fromhex(match[1])


def prove(digest, pem, pin):
    require(len(digest) == 32 and 1024 < len(pem) < 8192 and pem.startswith(b"-----BEGIN PRIVATE KEY-----"))
    # Input key material stays in the step's environment and a pipe. Never supply
    # it in the command line, temporary files, logging or the public job output.
    def openssl(*args, fds=()):
        return subprocess.run(["/usr/bin/openssl", *args], input=pem, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, env={}, pass_fds=fds, timeout=10).stdout
    public = openssl("rsa", "-noout", "-modulus", "-passin", "pass:")
    require(re.fullmatch(rb"Modulus=[0-9A-F]{768}\n", public))
    require(hashlib.sha256(bytes.fromhex(public[8:].decode())).hexdigest() == pin)
    read, write = os.pipe()
    try:
        with os.fdopen(write, "wb") as stream:
            stream.write(DOMAIN + digest)
        proof = openssl("dgst", "-sha256", "-passin", "pass:", "-sign", "/dev/stdin",
                        "/dev/fd/" + str(read), fds=(read,))
    finally:
        os.close(read)
    require(len(proof) == 384)
    return base64.b64encode(proof).decode("ascii")


def main():
    repo = field("QUEUE_REPOSITORY", r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
    issue = repo + "/issues/" + field("QUEUE_ISSUE", r"[1-9][0-9]{0,14}")
    author = field("REQUEST_AUTHOR_ID", r"[1-9][0-9]{0,19}")
    pin = field("RELEASE_MODULUS_SHA256", r"[a-f0-9]{64}")
    request, digest = latest(repo, issue, author)
    proof = prove(digest, os.environ["RELEASE_SIGNING_PEM"].encode("ascii"), pin)
    require(latest(repo, issue, author) == (request, digest))
    reply = f"modsync-proof-v1 {request} {digest.hex()} {proof}"
    require(api(issue + "/comments", reply)["body"] == reply)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Patch confirmation stopped. Check the private queue and signing policy.")
