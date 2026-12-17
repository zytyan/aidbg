"""Translate the fixed, redacted corpus to read-only fixture probes. No script replay."""
import re

def probe(entry, text):
    values = {"i":"1","fd":"1","f.fd":"1","field":"rbytes","ctx":"(&http_ctx)",
              "umcf":"(&upstream)","inst":"1","dataAddr":"0","peers":"0","uscf":"0",
              "D":"((void*)0)","P0":"((void*)0)","P1":"((void*)0)","P2":"((void*)0)"}
    text = re.sub(r'\$\{([^}]+)\}', lambda m:values[m[1]],text)
    if entry=="eval":
        return "p "+text
    verb, _, expr = text.partition(" ")
    if verb in ("while","if","call"):
        return "p "+expr
    if verb=="set":
        # Inspect the source only. Never execute an assignment on the inferior.
        return "p "+expr.partition("=")[2].strip()
    if not re.fullmatch(r'(?:p(?:/x)?|print|ptype|whatis|printf|x/\d*[a-z]+)',verb):
        raise ValueError(verb)
    return text
