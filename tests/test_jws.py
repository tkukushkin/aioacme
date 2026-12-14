from cryptography.hazmat.primitives import hashes, hmac

from aioacme._jws import jws_encode


def test_jws_encode__hmac_key_with_non_ascii__returns_compact_utf8_json():
    result = jws_encode(
        payload='{"contact":["mailto:тест@example.com"]}'.encode(),
        key=hmac.HMAC(b'secret', hashes.SHA256()),
        headers={'url': 'https://acme.test/new-acct', 'kid': 'kéy'},
    )

    assert result == (
        b'{"protected":"eyJ1cmwiOiJodHRwczovL2FjbWUudGVzdC9uZXctYWNjdCIsImtpZCI6ImvDqXkiLCJhbGciOiJIUzI1NiJ9",'
        b'"payload":"eyJjb250YWN0IjpbIm1haWx0bzrRgtC10YHRgkBleGFtcGxlLmNvbSJdfQ",'
        b'"signature":"hBJZZe808ak0O_BN9bAHmG1wDeXHRzVsYEq8O_SyFmk"}'
    )
