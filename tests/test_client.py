import base64
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import aioacme
from aioacme._jwk import dump_jwk, make_jwk

_DIRECTORY_URL = 'https://acme.test/dir'
_NEW_NONCE_URL = 'https://acme.test/new-nonce'
_NEW_ORDER_URL = 'https://acme.test/new-order'
_DIRECTORY = {
    'newAccount': 'https://acme.test/new-account',
    'newNonce': _NEW_NONCE_URL,
    'newOrder': _NEW_ORDER_URL,
    'revokeCert': 'https://acme.test/revoke-cert',
    'keyChange': 'https://acme.test/key-change',
}
_IDENTIFIERS = [aioacme.Identifier('example.com')]
_ACCOUNT_URI = 'https://acme.test/acct/1'
_ORDER_URI = 'https://acme.test/my-order/1'
_ORDER = {
    'status': 'pending',
    'identifiers': [{'type': 'dns', 'value': 'example.com'}],
    'authorizations': ['https://acme.test/authz/1'],
    'finalize': 'https://acme.test/finalize/1',
}


def _b64_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def _jws_protected(request: httpx.Request) -> dict:
    return json.loads(_b64_decode(json.loads(request.content)['protected']))


def _jws_payload(request: httpx.Request) -> bytes:
    return _b64_decode(json.loads(request.content)['payload'])


@pytest.fixture
async def client():
    account_key = ec.generate_private_key(ec.SECP256R1())
    async with aioacme.Client(
        account_key=account_key, directory_url=_DIRECTORY_URL, account_uri=_ACCOUNT_URI
    ) as client:
        yield client


@pytest.fixture
def acme_mock():
    with respx.mock(assert_all_called=False) as mock:
        mock.get(_DIRECTORY_URL).respond(json=_DIRECTORY)
        mock.head(_NEW_NONCE_URL).respond(headers={'Replay-Nonce': 'nonce'})
        yield mock


async def test_new_order__rate_limited__raises_rate_limited_error_with_retry_after(client, acme_mock):
    acme_mock.post(_NEW_ORDER_URL).respond(
        status_code=429,
        headers={'Replay-Nonce': 'next', 'Retry-After': '120'},
        json={'type': 'urn:ietf:params:acme:error:rateLimited', 'detail': 'too many certificates'},
    )

    with pytest.raises(aioacme.RateLimitedError) as exc_info:
        await client.new_order(_IDENTIFIERS)

    exc = exc_info.value
    assert isinstance(exc, aioacme.AcmeError)
    assert exc.error == aioacme.Error(type='urn:ietf:params:acme:error:rateLimited', detail='too many certificates')
    expected = datetime.now(timezone.utc) + timedelta(seconds=120)
    assert exc.retry_after is not None
    assert abs((exc.retry_after - expected).total_seconds()) < 5


async def test_new_order__rate_limited_without_retry_after_header__retry_after_is_none(client, acme_mock):
    acme_mock.post(_NEW_ORDER_URL).respond(
        status_code=429,
        headers={'Replay-Nonce': 'next'},
        json={'type': 'urn:ietf:params:acme:error:rateLimited', 'detail': 'too many'},
    )

    with pytest.raises(aioacme.RateLimitedError) as exc_info:
        await client.new_order(_IDENTIFIERS)

    assert exc_info.value.retry_after is None


async def test_new_order__other_error__raises_plain_acme_error(client, acme_mock):
    acme_mock.post(_NEW_ORDER_URL).respond(
        status_code=400,
        headers={'Replay-Nonce': 'next'},
        json={'type': 'urn:ietf:params:acme:error:malformed', 'detail': 'bad request'},
    )

    with pytest.raises(aioacme.AcmeError) as exc_info:
        await client.new_order(_IDENTIFIERS)

    assert not isinstance(exc_info.value, aioacme.RateLimitedError)
    assert exc_info.value.error.type == 'urn:ietf:params:acme:error:malformed'


@pytest.mark.parametrize('content', [b'<html>Bad Gateway</html>', b''])
async def test_new_order__non_json_error_body__raises_unknown_acme_error(client, acme_mock, content):
    acme_mock.post(_NEW_ORDER_URL).respond(status_code=502, headers={'Replay-Nonce': 'next'}, content=content)

    with pytest.raises(aioacme.AcmeError) as exc_info:
        await client.new_order(_IDENTIFIERS)

    assert exc_info.value.error == aioacme.Error(type='unknown', detail=content.decode())


async def test_new_order__bad_nonce__retries_request(client, acme_mock):
    route = acme_mock.post(_NEW_ORDER_URL).mock(
        side_effect=[
            httpx.Response(
                400,
                headers={'Replay-Nonce': 'next'},
                json={'type': 'urn:ietf:params:acme:error:badNonce', 'detail': 'bad nonce'},
            ),
            httpx.Response(
                201,
                headers={'Replay-Nonce': 'next', 'Location': 'https://acme.test/my-order/1'},
                json={
                    'status': 'pending',
                    'identifiers': [{'type': 'dns', 'value': 'example.com'}],
                    'authorizations': ['https://acme.test/authz/1'],
                    'finalize': 'https://acme.test/finalize/1',
                },
            ),
        ]
    )

    order = await client.new_order(_IDENTIFIERS)

    assert order.uri == 'https://acme.test/my-order/1'
    assert route.call_count == 2


async def test_update_account__tuple_contact__sends_contact_list(client, acme_mock):
    route = acme_mock.post(_ACCOUNT_URI).respond(
        status_code=200, headers={'Replay-Nonce': 'next'}, json={'status': 'valid'}
    )

    account = await client.update_account(contact=('mailto:admin@example.com',))

    assert _jws_payload(route.calls.last.request) == b'{"contact":["mailto:admin@example.com"]}'
    assert account.uri == _ACCOUNT_URI


async def test_new_order__tuple_identifiers_and_not_before__sends_new_order_request(client, acme_mock):
    route = acme_mock.post(_NEW_ORDER_URL).respond(
        status_code=201, headers={'Replay-Nonce': 'next', 'Location': _ORDER_URI}, json=_ORDER
    )

    await client.new_order((aioacme.Identifier('example.com'),), not_before=datetime(2026, 1, 1, tzinfo=timezone.utc))

    assert _jws_payload(route.calls.last.request) == (
        b'{"identifiers":[{"value":"example.com","type":"dns"}],"notBefore":"2026-01-01T00:00:00Z"}'
    )


async def test_answer_challenge__sends_empty_object(client, acme_mock):
    url = 'https://acme.test/chall/1'
    route = acme_mock.post(url).respond(
        status_code=200,
        headers={'Replay-Nonce': 'next'},
        json={'type': 'dns-01', 'url': url, 'status': 'pending', 'token': 'token'},
    )

    await client.answer_challenge(url)

    assert _jws_payload(route.calls.last.request) == b'{}'


async def test_get_order__sends_post_as_get(client, acme_mock):
    route = acme_mock.post(_ORDER_URI).respond(status_code=200, headers={'Replay-Nonce': 'next'}, json=_ORDER)

    order = await client.get_order(_ORDER_URI)

    assert _jws_payload(route.calls.last.request) == b''
    assert order.uri == _ORDER_URI


async def test_get_terms_of_service__directory_meta__returns_terms_of_service(client):
    with respx.mock() as mock:
        mock.get(_DIRECTORY_URL).respond(json={**_DIRECTORY, 'meta': {'termsOfService': 'https://acme.test/tos'}})

        assert await client.get_terms_of_service() == 'https://acme.test/tos'


async def test_get_terms_of_service__no_directory_meta__returns_none(client, acme_mock):
    assert await client.get_terms_of_service() is None


async def test_get_account__external_account_binding__sends_jwk_signed_with_mac_key(acme_mock):
    new_account_url = _DIRECTORY['newAccount']
    mac_key = b'mac-key'
    route = acme_mock.post(new_account_url).respond(
        status_code=201, headers={'Replay-Nonce': 'next', 'Location': _ACCOUNT_URI}, json={'status': 'valid'}
    )
    async with aioacme.Client(
        account_key=ec.generate_private_key(ec.SECP256R1()),
        directory_url=_DIRECTORY_URL,
        external_account_binding=aioacme.ExternalAccountBinding(kid='eab-kid', mac_key=mac_key),
    ) as client:
        account = await client.get_account()

    request = route.calls.last.request
    protected = _jws_protected(request)
    assert 'kid' not in protected
    payload = json.loads(_jws_payload(request))
    assert payload['termsOfServiceAgreed'] is True
    eab = payload['externalAccountBinding']
    assert json.loads(_b64_decode(eab['protected'])) == {'url': new_account_url, 'kid': 'eab-kid', 'alg': 'HS256'}
    assert json.loads(_b64_decode(eab['payload'])) == protected['jwk']
    mac = hmac.HMAC(mac_key, hashes.SHA256())
    mac.update(f'{eab["protected"]}.{eab["payload"]}'.encode())
    mac.verify(_b64_decode(eab['signature']))
    assert account.uri == _ACCOUNT_URI


async def test_change_key__sends_key_change_request_signed_with_new_key(client, acme_mock):
    key_change_url = _DIRECTORY['keyChange']
    route = acme_mock.post(key_change_url).respond(status_code=200, headers={'Replay-Nonce': 'next'})
    old_key = client.account_key
    new_key = ec.generate_private_key(ec.SECP384R1())

    await client.change_key(new_key)

    request = route.calls.last.request
    assert _jws_protected(request)['kid'] == _ACCOUNT_URI
    inner_jws = json.loads(_jws_payload(request))
    assert json.loads(_b64_decode(inner_jws['protected'])) == {
        'url': key_change_url,
        'jwk': json.loads(dump_jwk(make_jwk(new_key))),
        'alg': 'ES384',
    }
    assert json.loads(_b64_decode(inner_jws['payload'])) == {
        'account': _ACCOUNT_URI,
        'oldKey': json.loads(dump_jwk(make_jwk(old_key))),
    }
    assert client.account_key is new_key


async def test_revoke_certificate__certificate_key__sends_jwk_and_numeric_reason(client, acme_mock):
    route = acme_mock.post(_DIRECTORY['revokeCert']).respond(status_code=200, headers={'Replay-Nonce': 'next'})
    certificate_key = ec.generate_private_key(ec.SECP256R1())
    certificate = _self_signed_certificate(certificate_key)

    await client.revoke_certificate(certificate, key=certificate_key, reason=aioacme.RevocationReason.key_compromise)

    request = route.calls.last.request
    protected = _jws_protected(request)
    assert 'kid' not in protected
    assert protected['jwk'] == json.loads(dump_jwk(make_jwk(certificate_key)))
    der = base64.urlsafe_b64encode(certificate.public_bytes(serialization.Encoding.DER)).rstrip(b'=')
    assert _jws_payload(request) == b'{"certificate":"' + der + b'","reason":1}'


def _self_signed_certificate(key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'example.com')])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


async def test_get_terms_of_service__null_directory_meta__returns_none(client):
    with respx.mock() as mock:
        mock.get(_DIRECTORY_URL).respond(json={**_DIRECTORY, 'meta': None})

        assert await client.get_terms_of_service() is None


async def test_get_order__uri_in_response_body__uses_requested_uri(client, acme_mock):
    acme_mock.post(_ORDER_URI).respond(status_code=200, headers={'Replay-Nonce': 'next'}, json={**_ORDER, 'uri': None})

    order = await client.get_order(_ORDER_URI)

    assert order.uri == _ORDER_URI
