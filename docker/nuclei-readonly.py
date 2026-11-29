#!/usr/bin/env python3
"""Build the folder of nuclei templates a recon run may use without a person.

A tag is not a promise. Templates tagged `exposure` include ones that take a token found on
the target and try it against the vendor's API, and ones that send a POST from a raw request
that nuclei's own method filter does not see. So the gate does not select by tag: it allows
nuclei only with `-t` on the folder this script writes, and this script copies a template
there only when its text shows that every request is a plain GET to the target itself.

The test is on the template's text, line by line, and refuses whatever it does not
recognise. Run at image build, as root, so the folder is not the agent's to change:

    nuclei-readonly.py <nuclei-templates dir> <output dir>
"""
import os
import re
import shutil
import sys

# Only these folders are read: what a target runs, shows and has misconfigured.
FOLDERS = ["http/exposures", "http/misconfiguration", "http/technologies", "http/exposed-panels"]

# A template with any of these tags is left out, whatever else it is tagged.
BAD_TAGS = {
    "cve", "kev", "intrusive", "default-login", "rce", "lfi", "rfi", "xss", "ssrf", "oast", "oob", "sqli", "ssti", "xxe",
    "fuzz", "dast", "dos", "bruteforce", "brute-force", "injection", "exploit", "auth-bypass", "takeover", "upload",
    "fileupload", "deserialization", "traversal", "redirect", "crlf", "smuggling", "token-spray", "creds-stuffing",
}

# Keys that make a request something other than "GET this path on the target".
BAD_KEYS = re.compile(
    r"^\s*-?\s*(raw|payloads|attack|body|unsafe|race|race_count|pipeline|flow|code|javascript|headless|dns|tcp|ssl|network|"
    r"websocket|file|workflows|self-contained|fuzzing|digest-username|digest-password|signature|pre-condition|"
    r"iterate-all|skip-variables-check|cookie-reuse|disable-cookie)\s*:", re.M)

# Words that mean another host, a callback server, or a credential being sent.
BAD_TEXT = re.compile(r"interactsh|@Host|\{\{\s*(Hostname|Host|Port|FQDN|RDN|DN|TLD|SD|Scheme)\s*\}\}|\{\{\s*(username|password|token|secret|api_?key)", re.I)

# Request headers that log in, rename the host or steer a proxy.
BAD_HEADER = re.compile(r"^\s*(Authorization|Cookie|Host|Origin|X-Forwarded-[A-Za-z-]+|X-Original-URL|X-Rewrite-URL|X-HTTP-Method[A-Za-z-]*|X-Api-Key|Proxy-[A-Za-z-]+)\s*:", re.I | re.M)

PATH_OK = re.compile(r"^\{\{(BaseURL|RootURL)\}\}(/[^\s{}]*)?$")


def paths(lines):
    """The items of every `path:` list, or None when a list cannot be read."""
    out = []
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)(-\s*)?path\s*:\s*(.*)$", lines[i])
        i += 1
        if not m:
            continue
        if m.group(3).strip():
            return None  # an inline list or a scalar: not the form we read
        took = False
        while i < len(lines):
            item = re.match(r"^\s*-\s+(.*)$", lines[i])
            if not item:
                if lines[i].strip() == "" or lines[i].lstrip().startswith("#"):
                    i += 1
                    continue
                break
            value = item.group(1).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            out.append(value)
            took = True
            i += 1
        if not took:
            return None
    return out


def read_only(text):
    """Why this template is left out, or None when every request is a plain GET to the target."""
    if not re.search(r"^http\s*:", text, re.M):
        return "not an http template"
    if BAD_KEYS.search(text):
        return "a key beyond a plain request"
    if BAD_TEXT.search(text):
        return "names another host, a callback or a credential"
    if BAD_HEADER.search(text):
        return "sends a login, host or proxy header"
    tags = re.search(r"^\s*tags\s*:\s*(.+)$", text, re.M)
    if not tags:
        return "no tags"
    if BAD_TAGS & {t.strip().lower() for t in tags.group(1).split(",")}:
        return "an attack tag"
    methods = re.findall(r"^\s*-?\s*method\s*:\s*(\S+)", text, re.M)
    if not methods or any(m.strip("\"'").upper() != "GET" for m in methods):
        return "a method other than GET"
    found = paths(text.split("\n"))
    if not found:
        return "no path list that could be read"
    if len(found) > 40:
        return "more than 40 paths"
    for p in found:
        if not PATH_OK.match(p) or "://" in p or ".." in p or "%" in p and re.search(r"%(0[ad]|2e%2e)", p, re.I):
            return "a path that is not a plain path on the target"
    return None


def main():
    src, dst = sys.argv[1], sys.argv[2]
    if os.path.exists(dst):
        shutil.rmtree(dst)
    kept, left = 0, {}
    for folder in FOLDERS:
        for root, _, files in os.walk(os.path.join(src, folder)):
            for name in sorted(files):
                if not name.endswith(".yaml"):
                    continue
                full = os.path.join(root, name)
                with open(full, encoding="utf-8", errors="replace") as f:
                    text = f.read().replace("\r\n", "\n")
                why = read_only(text)
                if why:
                    left[why] = left.get(why, 0) + 1
                    continue
                out = os.path.join(dst, os.path.relpath(full, os.path.join(src, "http")))
                os.makedirs(os.path.dirname(out), exist_ok=True)
                shutil.copyfile(full, out)
                os.chmod(out, 0o444)
                kept += 1
    for root, dirs, _ in os.walk(dst):
        os.chmod(root, 0o555)
    print(f"nuclei-readonly: kept {kept} templates in {dst}")
    for why, n in sorted(left.items(), key=lambda kv: -kv[1]):
        print(f"  left out {n}: {why}")
    if kept == 0:
        sys.exit("nuclei-readonly: nothing kept; is the templates folder right?")


if __name__ == "__main__":
    main()
