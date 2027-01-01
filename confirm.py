"""Return one public proof. No queue, network requests or access to pack files."""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time

DOMAIN = b"NextGen/gameplay-patch/v1\0"
REPO = "7-Days-To-Die-Next-Gen/pack-signing"


def require(condition):
    if not condition:
        raise ValueError("Request rejected")


def field(name, pattern):
    text = os.environ[name]
    require(re.fullmatch(pattern, text, flags=re.ASCII))
    return text


def request(event, now):
    actor = field("PATCH_CALLER_ID", r"[1-9][0-9]{0,19}")
    require(os.environ["GITHUB_EVENT_NAME"] == "repository_dispatch" and
            os.environ["GITHUB_REPOSITORY"] == REPO and os.environ["GITHUB_REF"] == "refs/heads/main" and
            os.environ["GITHUB_REF_PROTECTED"] == "true" and os.environ["GITHUB_RUN_ATTEMPT"] == "1" and
            os.environ["GITHUB_ACTOR_ID"] == actor and os.environ.get("RUNNER_DEBUG") != "1")
    require(event["action"] == "patch-ready" and event["repository"]["full_name"] == REPO and
            event["repository"]["private"] is False and str(event["sender"]["id"]) == actor)
    payload = event["client_payload"]
    require(type(payload) is dict and set(payload) == {"digest", "issued"})
    require(type(payload["issued"]) is int and 0 <= now - payload["issued"] < 600)
    require(type(payload["digest"]) is str and re.fullmatch(r"[a-f0-9]{64}", payload["digest"]))
    return bytes.fromhex(payload["digest"])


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
    with open(os.environ["GITHUB_EVENT_PATH"], "rb") as source:
        event = json.loads(source.read(256 * 1024 + 1))
    digest = request(event, time.time())
    pin = field("RELEASE_MODULUS_SHA256", r"[a-f0-9]{64}")
    proof = prove(digest, os.environ["RELEASE_SIGNING_PEM"].encode("ascii"), pin)
    require(request(event, time.time()) == digest)
    # This one line is intentionally public. It conveys no publication authority.
    print(f"modsync-dispatch-v1 {digest.hex()} {proof}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Patch confirmation stopped. Check the protected branch, event and signer configuration.")
