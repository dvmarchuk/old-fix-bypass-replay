"""Pack policy.rego into the bundle file the proxy downloads. usage: python3 -I make_bundle.py <policy.rego> <out.tar.gz>"""
import io, sys, tarfile
data = open(sys.argv[1], 'rb').read()
with tarfile.open(sys.argv[2], 'w:gz') as t:
    info = tarfile.TarInfo('policy.rego'); info.size = len(data); t.addfile(info, io.BytesIO(data))
