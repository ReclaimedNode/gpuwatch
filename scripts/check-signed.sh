#!/bin/bash
# Is signed/collector.py signed with the RELEASE_KEY in gpuwatch.py, and of this COLLECTOR_REV? Used by the image build.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'EOF'
import os, sys, tempfile
sys.path.insert(0, ".")
import gpuwatch as gw
with open("signed/collector.py", "rb") as f:
    code = f.read()
with open("signed/collector.py.sig") as f:
    sig = f.read()
with tempfile.TemporaryDirectory() as d:
    signers = os.path.join(d, "signers")
    with open(signers, "w") as f:
        f.write(gw.signers_line(gw.RELEASE_KEY))
    bad = gw.verify_signature(code, sig, signers)
rev = gw.rev_of(code.decode())
if not bad and rev != gw.COLLECTOR_REV:
    bad = "it is revision %s, expected %d" % (rev, gw.COLLECTOR_REV)
if bad:
    sys.exit("signed collector: " + bad)
print("signed collector: revision %d, signature good" % rev)
EOF
