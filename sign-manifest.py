#!/usr/bin/env python3
"""Sign only a fixed-size, canonical release manifest. Never read or execute worker code."""
import base64, datetime as dt, json, os, pathlib, re, subprocess, sys, tempfile

def canonical(raw, now=None):
    if not 0<len(raw)<=4096:
        raise ValueError("Invalid manifest size")
    m=json.loads(raw)
    if not isinstance(m,dict) or set(m)!={"channel","sequence","source_commit","worker_sha256","issued_utc","expires_utc"}:
        raise ValueError("Invalid fields")
    if m["channel"]!="techline-agent-stable" or type(m["sequence"]) is not int or not 6001<=m["sequence"]<=2**31-1:
        raise ValueError("Invalid sequence or channel")
    for field,n in (("source_commit",40),("worker_sha256",64)):
        if not isinstance(m[field],str) or not re.fullmatch("[a-f0-9]{"+str(n)+"}",m[field]):
            raise ValueError("Invalid digest")
    def date(s):
        return dt.datetime.strptime(s,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    now=now or dt.datetime.now(dt.timezone.utc)
    issued,expires=date(m["issued_utc"]),date(m["expires_utc"])
    if not issued<=now+dt.timedelta(minutes=5) or not now<expires or not issued<expires<=issued+dt.timedelta(days=30):
        raise ValueError("Invalid validity period")
    return (json.dumps(m,sort_keys=True,separators=(",",":"))+"\n").encode()

def sign(raw,key):
    if not key or len(key)>4096:
        raise ValueError("Missing or invalid signing key")
    manifest=canonical(raw)
    # Strictly decode a single-line transport format or accept an ordinary PEM.
    # Do not log the key, parsed key material, or OpenSSL error details.
    try:
        key=key.strip()
        if key.startswith("PEM64:"):
            key=base64.b64decode(key[6:],validate=True).decode("ascii")
        key=key.replace("\r\n","\n").strip()
        match=re.fullmatch(r"-----BEGIN PRIVATE KEY-----\n([A-Za-z0-9+/=\n]+)\n-----END PRIVATE KEY-----",key)
        if not match:
            raise ValueError("Invalid PEM")
        base64.b64decode(match[1].replace("\n",""),validate=True)
    except (ValueError,UnicodeError):
        raise ValueError("Invalid signing key format") from None
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="techline-sign-") as d:
        p=pathlib.Path(d)
        (p/"key.pem").write_text(key+"\n")
        (p/"manifest").write_bytes(manifest)
        parsed=subprocess.run(["openssl","pkey","-in",str(p/"key.pem"),"-pubout","-out",str(p/"public.pem")],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
        if parsed.returncode:
            raise ValueError("Private key could not be parsed")
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(p/"key.pem"),"-rawin","-in",str(p/"manifest"),"-out",str(p/"signature")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
        signature=(p/"signature").read_bytes()
        if len(signature)!=64:
            raise ValueError("Unexpected signature")
        return manifest,signature

if __name__=="__main__":
    try:
        # The input is non-secret release metadata only.
        raw=pathlib.Path("release-request.json").read_bytes()
        manifest,signature=sign(raw,os.environ.pop("AGENT_RELEASE_SIGNING_KEY",""))
        print("TECHLINE_MANIFEST_BASE64="+base64.b64encode(manifest).decode())
        print("TECHLINE_SIGNATURE_BASE64="+base64.b64encode(signature).decode())
    except Exception as e:
        print("SIGNING STOP: "+type(e).__name__,file=sys.stderr)
        sys.exit(1)
