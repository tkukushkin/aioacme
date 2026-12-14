import hashlib
import sys
from base64 import b64decode
from collections.abc import Callable, Sequence
from dataclasses import fields
from datetime import datetime, timezone
from ssl import SSLContext
from types import TracebackType
from typing import TYPE_CHECKING, Final, Literal, TypeVar

import anyio
import httpx
import serpyco_rs
from cryptography import x509
from cryptography.hazmat.primitives import hashes, hmac, serialization

from aioacme._directories import LETS_ENCRYPT_STAGING_DIRECTORY
from aioacme._exceptions import AcmeError, RateLimitedError
from aioacme._jwk import JWK, dump_jwk, jwk_thumbprint, make_jwk
from aioacme._jws import dump_jws, jws_encode
from aioacme._messages import (
    ChallengeResponseRequest,
    DeactivateAuthorizationRequest,
    Directory,
    FinalizeOrderRequest,
    KeyChangeRequest,
    NewAccountRequest,
    NewOrderRequest,
    RevokeCertificateRequest,
    UpdateAccountRequest,
)
from aioacme._models import (
    Account,
    AccountBody,
    AccountStatus,
    Authorization,
    AuthorizationBody,
    Challenge,
    Error,
    ExternalAccountBinding,
    Identifier,
    Order,
    OrderBody,
    RevocationReason,
)
from aioacme._types import PrivateKeyTypes
from aioacme._utils import b64_encode, parse_retry_after

if sys.version_info >= (3, 11):
    from typing import Self
else:
    from typing_extensions import Self

if TYPE_CHECKING:
    from _typeshed import DataclassInstance

_T = TypeVar('_T')

_directory_serializer = serpyco_rs.Serializer(Directory, camelcase_fields=True, codec=serpyco_rs.JSON)
_account_serializer = serpyco_rs.Serializer(AccountBody, camelcase_fields=True, codec=serpyco_rs.JSON)
_error_serializer = serpyco_rs.Serializer(Error, camelcase_fields=True, codec=serpyco_rs.JSON)
_authorization_serializer = serpyco_rs.Serializer(AuthorizationBody, camelcase_fields=True, codec=serpyco_rs.JSON)
_order_serializer = serpyco_rs.Serializer(OrderBody, camelcase_fields=True, codec=serpyco_rs.JSON)
_challenge_serializer = serpyco_rs.Serializer(Challenge, camelcase_fields=True, codec=serpyco_rs.JSON)

_new_account_request_serializer = serpyco_rs.Serializer(
    NewAccountRequest, camelcase_fields=True, omit_none=True, codec=serpyco_rs.JSON
)
_update_account_request_serializer = serpyco_rs.Serializer(
    UpdateAccountRequest, camelcase_fields=True, omit_none=True, codec=serpyco_rs.JSON
)
_key_change_request_serializer = serpyco_rs.Serializer(KeyChangeRequest, camelcase_fields=True, codec=serpyco_rs.JSON)
_new_order_request_serializer = serpyco_rs.Serializer(
    NewOrderRequest, camelcase_fields=True, omit_none=True, codec=serpyco_rs.JSON
)
_finalize_order_request_serializer = serpyco_rs.Serializer(
    FinalizeOrderRequest, camelcase_fields=True, codec=serpyco_rs.JSON
)
_challenge_response_request_serializer = serpyco_rs.Serializer(
    ChallengeResponseRequest, camelcase_fields=True, codec=serpyco_rs.JSON
)
_deactivate_authorization_request_serializer = serpyco_rs.Serializer(
    DeactivateAuthorizationRequest, camelcase_fields=True, codec=serpyco_rs.JSON
)
_revoke_certificate_request_serializer = serpyco_rs.Serializer(
    RevokeCertificateRequest, camelcase_fields=True, codec=serpyco_rs.JSON
)


class Client:
    account_key: PrivateKeyTypes
    directory_url: Final[str]
    account_uri: str | None
    external_account_binding: ExternalAccountBinding | None

    def __init__(
        self,
        *,
        account_key: PrivateKeyTypes,
        directory_url: str = LETS_ENCRYPT_STAGING_DIRECTORY,
        account_uri: str | None = None,
        external_account_binding: ExternalAccountBinding | None = None,
        ssl: SSLContext | bool = True,
    ) -> None:
        """
        Create new ACME client.

        By using this library you agree to the terms of service of the ACME server you are using.

        :param account_key: private key for account.
        :param directory_url: URL to get directory.
        :param account_uri: optional account URI, if not provided, it would be fetched on first request.
        :param ssl: SSL context.
        """
        self.account_key = account_key
        self.directory_url = directory_url
        self.account_uri = account_uri
        self.external_account_binding = external_account_binding

        self._account_key_jwk = make_jwk(self.account_key)
        self._account_key_jwk_thumbprint = jwk_thumbprint(self._account_key_jwk)

        self._directory: Directory | None = None
        self._client = httpx.AsyncClient(verify=ssl, timeout=httpx.Timeout(300))

        self._nonces: list[str] = []
        self._get_nonce_lock = anyio.Lock()

    async def get_terms_of_service(self) -> str | None:
        meta = (await self._get_directory()).meta
        return meta.terms_of_service if meta else None

    async def get_account(self) -> Account:
        """
        Get account info.

        Registers new account if it doesn't exist.
        """
        if self.account_uri is None:
            url = (await self._get_directory()).new_account
            jwk = self._account_key_jwk
            external_account_binding = None
            if self.external_account_binding:
                mac_key = self.external_account_binding.mac_key
                mac_key = b64decode(mac_key) if isinstance(mac_key, str) else mac_key
                external_account_binding = jws_encode(
                    key=hmac.HMAC(mac_key, hashes.SHA256()),
                    url=url,
                    kid=self.external_account_binding.kid,
                    payload=dump_jwk(jwk),
                )
            payload = _new_account_request_serializer.dump(
                NewAccountRequest(terms_of_service_agreed=True, external_account_binding=external_account_binding)
            )
        else:
            url = self.account_uri
            payload = b''
            jwk = None

        response = await self._request(url=url, payload=payload, jwk=jwk)
        account = _with_uri(
            Account, _account_serializer.load(response.content), uri=self.account_uri or response.headers['Location']
        )
        self.account_uri = account.uri
        return account

    async def update_account(
        self, *, contact: Sequence[str] | None = None, status: Literal[AccountStatus.deactivated] | None = None
    ) -> Account:
        """
        Update account info.

        :param contact: list of contacts.
        :param status: new account status, accepts only :attr:`.AccountStatus.deactivated`.
        """
        uri = await self._get_account_uri()
        request = UpdateAccountRequest(contact=list(contact) if contact is not None else None, status=status)
        response = await self._request(url=uri, payload=_update_account_request_serializer.dump(request))
        return _with_uri(Account, _account_serializer.load(response.content), uri=uri)

    async def new_order(
        self,
        identifiers: Sequence[Identifier],
        *,
        not_before: datetime | None = None,
        not_after: datetime | None = None,
    ) -> Order:
        """
        Create new certificate order.

        :param identifiers: list of identifiers (domains or ips).
        :param not_before: the requested value of the notBefore field in the certificate.
        :param not_after: the requested value of the notAfter field in the certificate.
        """
        url = (await self._get_directory()).new_order

        request = NewOrderRequest(identifiers=list(identifiers), not_before=not_before, not_after=not_after)
        response = await self._request(url, payload=_new_order_request_serializer.dump(request))
        return _with_uri(Order, _order_serializer.load(response.content), uri=response.headers['Location'])

    async def get_order(self, order_uri: str) -> Order:
        """
        Get existing order.

        :param order_uri: order URI.
        """
        response = await self._request(order_uri)
        return _with_uri(Order, _order_serializer.load(response.content), uri=order_uri)

    async def get_authorization(self, authorization_uri: str) -> Authorization:
        """
        Get existing authorization.

        :param authorization_uri: authorization URI.
        """
        response = await self._request(authorization_uri)
        return _with_uri(Authorization, _authorization_serializer.load(response.content), uri=authorization_uri)

    def get_dns_challenge_domain(self, domain: str) -> str:
        """
        Generate domain for DNS challenge.

        :param domain: domain.
        """
        return f'_acme-challenge.{domain}'

    def get_dns_challenge_validation(self, token: str) -> str:
        """
        Generate TXT record value for DNS challenge.

        :param token: challenge token.
        """
        return b64_encode(
            hashlib.sha256(f'{token}.{self._account_key_jwk_thumbprint}'.encode('ascii')).digest()
        ).decode('ascii')

    async def answer_challenge(self, url: str) -> Challenge:
        """
        Respond to the challenge.

        https://datatracker.ietf.org/doc/html/rfc8555#section-7.5.1

        :param url: challenge url.
        """
        response = await self._request(
            url, payload=_challenge_response_request_serializer.dump(ChallengeResponseRequest())
        )
        return _challenge_serializer.load(response.content)

    async def deactivate_authorization(self, uri: str) -> Authorization:
        """
        Deactivate authorization.

        https://datatracker.ietf.org/doc/html/rfc8555#section-7.5.2

        :param uri: authorization URI.
        """
        request = DeactivateAuthorizationRequest()
        response = await self._request(uri, payload=_deactivate_authorization_request_serializer.dump(request))
        return _with_uri(Authorization, _authorization_serializer.load(response.content), uri=uri)

    async def finalize_order(self, finalize: str, csr: x509.CertificateSigningRequest) -> Order:
        """
        Finalize the order by submitting the CSR to issue certificate.

        :param finalize: finalize uri.
        :param csr: CSR.
        """
        request = FinalizeOrderRequest(csr=b64_encode(csr.public_bytes(serialization.Encoding.DER)).decode('ascii'))
        response = await self._request(finalize, payload=_finalize_order_request_serializer.dump(request))
        return _with_uri(Order, _order_serializer.load(response.content), uri=response.headers['Location'])

    async def get_certificate(self, certificate: str) -> bytes:
        """
        Download ready certificate in PEM format.

        :param certificate: certificate URL.
        """
        response = await self._request(certificate)
        return response.content

    async def revoke_certificate(
        self,
        certificate: x509.Certificate,
        key: PrivateKeyTypes | None = None,
        reason: RevocationReason = RevocationReason.unspecified,
    ) -> None:
        """
        Revoke certificate.

        https://datatracker.ietf.org/doc/html/rfc8555#section-7.6

        :param certificate: certificate.
        :param key: private key, if you want to revoke certificate without account key.
        :param reason: reason.
        """
        request = RevokeCertificateRequest(
            certificate=b64_encode(certificate.public_bytes(serialization.Encoding.DER)).decode('ascii'),
            reason=reason,
        )
        await self._request(
            (await self._get_directory()).revoke_cert,
            payload=_revoke_certificate_request_serializer.dump(request),
            jwk=make_jwk(key) if key else None,
            key=key,
        )

    async def change_key(self, new_account_key: PrivateKeyTypes) -> None:
        """
        Change private key for current account.
        Further requests will be signed with this new key.

        https://datatracker.ietf.org/doc/html/rfc8555#section-7.6

        :param new_account_key: new private key.
        """
        new_account_key_jwk = make_jwk(new_account_key)

        url = (await self._get_directory()).key_change
        request = KeyChangeRequest(account=await self._get_account_uri(), old_key=self._account_key_jwk)
        inner_jws = jws_encode(
            payload=_key_change_request_serializer.dump(request),
            key=new_account_key,
            url=url,
            jwk=new_account_key_jwk,
        )
        await self._request(url, payload=dump_jws(inner_jws))
        self.account_key = new_account_key
        self._account_key_jwk = new_account_key_jwk
        self._account_key_jwk_thumbprint = jwk_thumbprint(new_account_key_jwk)

    async def _get_account_uri(self) -> str:
        return self.account_uri or (await self.get_account()).uri

    async def _request(
        self,
        url: str,
        *,
        payload: bytes = b'',
        jwk: JWK | None = None,
        key: PrivateKeyTypes | None = None,
    ) -> httpx.Response:
        response = await self._client.post(
            url,
            content=await self._wrap_in_jws(url=url, payload=payload, jwk=jwk, key=key),
            headers={'Content-Type': 'application/jose+json'},
        )

        self._add_nounce(response)

        if response.status_code < 300:
            return response

        try:
            error = _error_serializer.load(response.content)
        except serpyco_rs.DecodeError:
            error = Error(type='unknown', detail=response.text)

        if error.type == 'urn:ietf:params:acme:error:badNonce':
            # retry bad nonce
            return await self._request(url, payload=payload, jwk=jwk, key=key)

        if error.type == 'urn:ietf:params:acme:error:rateLimited':
            raise RateLimitedError(
                error,
                retry_after=parse_retry_after(response.headers.get('Retry-After'), now=datetime.now(timezone.utc)),
            )

        raise AcmeError(error)

    async def _wrap_in_jws(
        self,
        *,
        url: str,
        payload: bytes,
        jwk: JWK | None = None,
        key: PrivateKeyTypes | None = None,
    ) -> bytes:
        kid = None if jwk is not None else await self._get_account_uri()
        nonce = await self._get_nonce()
        jws = jws_encode(payload=payload, key=key or self.account_key, url=url, jwk=jwk, kid=kid, nonce=nonce)
        return dump_jws(jws)

    async def _get_nonce(self) -> str:
        async with self._get_nonce_lock:
            if not self._nonces:
                response = await self._client.head((await self._get_directory()).new_nonce)
                self._add_nounce(response)
            return self._nonces.pop()

    def _add_nounce(self, response: httpx.Response) -> None:
        self._nonces.append(response.headers['Replay-Nonce'])

    async def _get_directory(self) -> Directory:
        if self._directory is None:
            response = await self._client.get(self.directory_url)
            response.raise_for_status()
            self._directory = _directory_serializer.load(response.content)

        return self._directory

    async def close(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        with anyio.CancelScope(shield=True):
            await self.close()


def _with_uri(cls: Callable[..., _T], body: 'DataclassInstance', *, uri: str) -> _T:
    return cls(uri=uri, **{field.name: getattr(body, field.name) for field in fields(body)})
