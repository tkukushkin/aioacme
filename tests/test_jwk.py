from aioacme._jwk import JWK, jwk_thumbprint


def test_jwk_thumbprint__rfc7638_example__matches_rfc():
    # https://datatracker.ietf.org/doc/html/rfc7638#section-3.1
    jwk = JWK(
        {
            'kty': 'RSA',
            'n': (
                '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw'
            ),
            'e': 'AQAB',
        }
    )

    assert jwk_thumbprint(jwk) == 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs'


def test_jwk_thumbprint__unsorted_keys__sorts_keys():
    jwk = JWK({'y': 'yy', 'x': 'xx', 'kty': 'EC', 'crv': 'P-256'})

    assert jwk_thumbprint(jwk) == 'SEi9d4cBshuN6b_P6QJwjxHR1T8z7LazAFlYcaYHfcg'
