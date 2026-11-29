"""Second, independent check of the committed vectors with Python `cryptography` (no shared code with src/).

    python cross-check/verify_python.py      exit 0 iff signatures and JCS bytes match vectors.json expectations

It checks only the cryptographic layer (Ed25519 over the RFC 7515 signing input, RFC 8785 payload and header bytes);
claim structure and scope are covered by verify.mjs.
"""
import base64, json, os, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

AQUI = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'vectors')
d = lambda s: base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
suite = json.load(open(os.path.join(AQUI, 'vectors.json'), encoding='utf-8'))
keys = {k['kid']: Ed25519PublicKey.from_public_bytes(d(k['x'])) for k in json.load(open(os.path.join(AQUI, 'test-jwks.json')))['keys']}
SIG_FAILS = {'invalid_signature', 'unknown_kid'}
fallos = 0
for nombre, v in suite['vectors'].items():
    h, p, s = v['jws'].split('.')
    cab = json.loads(d(h))
    k = keys.get(cab['kid'])
    try:
        k.verify(d(s), f'{h}.{p}'.encode('ascii'))
        firma = True
    except Exception:
        firma = False
    canon = lambda b: json.dumps(json.loads(b), sort_keys=True, separators=(',', ':'), ensure_ascii=False) == b
    datos = d(p).decode('utf-8')
    jcs = canon(datos)
    hjcs = canon(d(h).decode('utf-8'))
    esperado = v['expect']['authenticity']
    bien = (firma == (esperado not in SIG_FAILS)) and (jcs == (esperado != 'non_canonical_payload')) \
        and (hjcs == v['expect'].get('header_jcs', True))
    fallos += not bien
    print(f"{'PASS' if bien else 'FAIL'}  {nombre:28} signature={'ok' if firma else 'rejected'}  jcs={'yes' if jcs else 'no'}  header_jcs={'yes' if hjcs else 'no'}")
print(f'\npython cross-check: {len(suite["vectors"]) - fallos} pass, {fallos} fail')
sys.exit(1 if fallos else 0)
