from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from aioacme._jwk import JWK
from aioacme._jws import Jws
from aioacme._models import AccountStatus, AuthorizationStatus, Identifier, RevocationReason


@dataclass(frozen=True, slots=True)
class DirectoryMeta:
    terms_of_service: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Directory:
    new_account: str
    new_nonce: str
    new_order: str
    revoke_cert: str
    key_change: str
    meta: DirectoryMeta | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class NewAccountRequest:
    terms_of_service_agreed: bool
    external_account_binding: Jws | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class UpdateAccountRequest:
    contact: list[str] | None = None
    status: Literal[AccountStatus.deactivated] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class KeyChangeRequest:
    account: str
    old_key: JWK


@dataclass(frozen=True, slots=True, kw_only=True)
class NewOrderRequest:
    identifiers: list[Identifier]
    not_before: datetime | None = None
    not_after: datetime | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class FinalizeOrderRequest:
    csr: str


@dataclass(frozen=True, slots=True)
class ChallengeResponseRequest:
    """Empty object that tells the server the challenge is ready (RFC 8555, section 7.5.1)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class DeactivateAuthorizationRequest:
    status: Literal[AuthorizationStatus.deactivated] = AuthorizationStatus.deactivated


@dataclass(frozen=True, slots=True, kw_only=True)
class RevokeCertificateRequest:
    certificate: str
    reason: RevocationReason
