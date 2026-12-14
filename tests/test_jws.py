import base64

from cryptography.hazmat.primitives import hashes, hmac

from aioacme._jwk import OkpJwk
from aioacme._jws import dump_jws, jws_encode


def _b64_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def test_jws_encode__hmac_key_with_non_ascii__returns_compact_utf8_json():
    jws = jws_encode(
        payload='{"contact":["mailto:тест@example.com"]}'.encode(),
        key=hmac.HMAC(b'secret', hashes.SHA256()),
        url='https://acme.test/new-acct',
        kid='kéy',
    )

    assert dump_jws(jws) == (
        b'{"protected":"eyJ1cmwiOiJodHRwczovL2FjbWUudGVzdC9uZXctYWNjdCIsImtpZCI6ImvDqXkiLCJhbGciOiJIUzI1NiJ9",'
        b'"payload":"eyJjb250YWN0IjpbIm1haWx0bzrRgtC10YHRgkBleGFtcGxlLmNvbSJdfQ",'
        b'"signature":"hBJZZe808ak0O_BN9bAHmG1wDeXHRzVsYEq8O_SyFmk"}'
    )


def test_jws_encode__jwk_and_nonce__protected_header_omits_kid():
    jws = jws_encode(
        payload=b'',
        key=hmac.HMAC(b'secret', hashes.SHA256()),
        url='https://acme.test/new-acct',
        jwk=OkpJwk(crv='Ed25519', x='xx'),
        nonce='nonce',
    )

    assert _b64_decode(jws.protected) == (
        b'{"url":"https://acme.test/new-acct","jwk":{"crv":"Ed25519","kty":"OKP","x":"xx"},'
        b'"nonce":"nonce","alg":"HS256"}'
    )
