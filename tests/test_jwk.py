from aioacme._jwk import EcJwk, OkpJwk, RsaJwk, dump_jwk, jwk_thumbprint


def test_jwk_thumbprint__rfc7638_rsa_example__matches_rfc():
    # https://datatracker.ietf.org/doc/html/rfc7638#section-3.1
    jwk = RsaJwk(
        e='AQAB',
        n=(
            '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw'
        ),
    )

    assert jwk_thumbprint(jwk) == 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs'


def test_jwk_thumbprint__rfc8037_okp_example__matches_rfc():
    # https://datatracker.ietf.org/doc/html/rfc8037#appendix-A.3
    jwk = OkpJwk(crv='Ed25519', x='11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo')

    assert jwk_thumbprint(jwk) == 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k'


def test_jwk_thumbprint__ec__uses_sorted_compact_json():
    jwk = EcJwk(crv='P-256', x='xx', y='yy')

    assert jwk_thumbprint(jwk) == 'SEi9d4cBshuN6b_P6QJwjxHR1T8z7LazAFlYcaYHfcg'


def test_dump_jwk__each_key_type__dumps_own_members():
    assert dump_jwk(EcJwk(crv='P-256', x='xx', y='yy')) == b'{"crv":"P-256","kty":"EC","x":"xx","y":"yy"}'
    assert dump_jwk(RsaJwk(e='AQAB', n='nn')) == b'{"e":"AQAB","kty":"RSA","n":"nn"}'
    assert dump_jwk(OkpJwk(crv='Ed25519', x='xx')) == b'{"crv":"Ed25519","kty":"OKP","x":"xx"}'
