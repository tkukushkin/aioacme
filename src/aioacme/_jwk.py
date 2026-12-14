import hashlib
import sys
from dataclasses import dataclass
from typing import Literal, TypeAlias

import serpyco_rs
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from aioacme._types import PrivateKeyTypes
from aioacme._utils import b64_encode

if sys.version_info >= (3, 11):
    from typing import assert_never
else:
    from typing_extensions import assert_never


# Fields are in lexicographic order with only the required members: jwk_thumbprint relies on it (RFC 7638).
# `kty` is a Literal so that serializing the JWK union picks the right model.
@dataclass(frozen=True, slots=True, kw_only=True)
class EcJwk:
    crv: str
    kty: Literal['EC'] = 'EC'
    x: str
    y: str


@dataclass(frozen=True, slots=True, kw_only=True)
class RsaJwk:
    e: str
    kty: Literal['RSA'] = 'RSA'
    n: str


@dataclass(frozen=True, slots=True, kw_only=True)
class OkpJwk:
    crv: str
    kty: Literal['OKP'] = 'OKP'
    x: str


JWK: TypeAlias = EcJwk | RsaJwk | OkpJwk

# pyright 1.1.400 (pinned in uv.lock) does not accept a union as TypeForm; newer versions do.
_jwk_serializer: serpyco_rs.Serializer[JWK, serpyco_rs.Json] = serpyco_rs.Serializer(JWK, codec=serpyco_rs.JSON)  # pyright: ignore[reportArgumentType]


def make_jwk(key: PrivateKeyTypes) -> JWK:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        ec_public_key = key.public_key()
        ec_public_numbers = ec_public_key.public_numbers()

        crv = {'secp256r1': 'P-256', 'secp384r1': 'P-384', 'secp521r1': 'P-521'}[ec_public_key.curve.name]
        byte_length = (ec_public_key.curve.key_size + 7) // 8

        return EcJwk(
            crv=crv,
            x=_int_to_base64url(ec_public_numbers.x, byte_length=byte_length),
            y=_int_to_base64url(ec_public_numbers.y, byte_length=byte_length),
        )

    if isinstance(key, rsa.RSAPrivateKey):
        rsa_public_numbers = key.public_key().public_numbers()
        return RsaJwk(
            e=_int_to_base64url(rsa_public_numbers.e),
            n=_int_to_base64url(rsa_public_numbers.n),
        )

    if isinstance(key, ed25519.Ed25519PrivateKey):
        return OkpJwk(
            crv='Ed25519',
            x=b64_encode(
                key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode('ascii'),
        )

    assert_never(key)


def dump_jwk(jwk: JWK) -> bytes:
    return _jwk_serializer.dump(jwk)


def jwk_thumbprint(jwk: JWK) -> str:
    jwk_hash = hashlib.sha256(dump_jwk(jwk)).digest()
    return b64_encode(jwk_hash).decode('ascii')


def _int_to_base64url(number: int, *, byte_length: int | None = None) -> str:
    byte_length = byte_length or (number.bit_length() + 7) // 8
    return b64_encode(number.to_bytes(byte_length, byteorder='big')).decode('ascii')
