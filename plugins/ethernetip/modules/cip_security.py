import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from modules.discovery import validate_target


MODES = ('enabled', 'disabled', 'unknown')
LEGACY_POLICIES = ('denied', 'allowed', 'unknown')
MAPPING_STATES = ('verified', 'not_verified', 'not_applicable', 'unknown')
TRUST_STATES = ('managed', 'unmanaged', 'unknown')
LIFECYCLE_STATES = ('managed', 'partial', 'unmanaged', 'unknown')
TRANSPORTS = ('TLS', 'DTLS', 'CIP_AUTHORIZATION')


@dataclass(frozen=True)
class CertificateEvidence:
    subject: str
    issuer: str
    sha256_fingerprint: str
    not_before_utc: str
    not_after_utc: str


@dataclass(frozen=True)
class CIPSecurityEvidence:
    name: str
    target: str
    evidence_reference: str
    source: str
    mode: str
    secure_transports: tuple[str, ...]
    legacy_plaintext: str
    peer_identity_mapping: str
    certificate_trust: str
    certificate_lifecycle: str
    certificates: tuple[CertificateEvidence, ...]

    @classmethod
    def load(cls, path: str) -> 'CIPSecurityEvidence':
        with Path(path).open(encoding='utf-8-sig') as stream:
            data = json.load(stream)
        fields = {
            'name', 'target', 'evidence_reference', 'source', 'mode',
            'secure_transports', 'legacy_plaintext', 'peer_identity_mapping',
            'certificate_trust', 'certificate_lifecycle', 'certificates',
        }
        if not isinstance(data, dict) or set(data) != fields:
            raise ValueError('CIP Security evidence contains unsupported or missing fields.')
        for field in ('name', 'evidence_reference', 'source'):
            if not isinstance(data[field], str) or not data[field].strip():
                raise ValueError(f'CIP Security evidence {field} must be a non-empty string.')
        if data['mode'] not in MODES:
            raise ValueError('CIP Security mode must be enabled, disabled or unknown.')
        if data['legacy_plaintext'] not in LEGACY_POLICIES:
            raise ValueError('Legacy plaintext policy must be denied, allowed or unknown.')
        if data['peer_identity_mapping'] not in MAPPING_STATES:
            raise ValueError('Peer identity mapping has an unsupported status.')
        if data['certificate_trust'] not in TRUST_STATES:
            raise ValueError('Certificate trust has an unsupported status.')
        if data['certificate_lifecycle'] not in LIFECYCLE_STATES:
            raise ValueError('Certificate lifecycle has an unsupported status.')
        transports = data['secure_transports']
        if (not isinstance(transports, list) or (not transports and data['mode'] == 'enabled')
                or any(not isinstance(item, str) or item not in TRANSPORTS for item in transports)
                or len(set(transports)) != len(transports)):
            raise ValueError('secure_transports must contain distinct supported transport names; '
                             'it may be empty only when the mode is disabled or unknown.')

        certificates = []
        cert_fields = {'subject', 'issuer', 'sha256_fingerprint', 'not_before_utc', 'not_after_utc'}
        if not isinstance(data['certificates'], list):
            raise ValueError('certificates must be a JSON list.')
        for item in data['certificates']:
            if not isinstance(item, dict) or set(item) != cert_fields:
                raise ValueError('Each certificate requires subject, issuer, fingerprint and validity dates.')
            if any(not isinstance(item[field], str) or not item[field].strip()
                   for field in ('subject', 'issuer', 'sha256_fingerprint', 'not_before_utc', 'not_after_utc')):
                raise ValueError('Certificate evidence fields must be non-empty strings.')
            fingerprint = item['sha256_fingerprint'].replace(':', '').lower()
            if len(fingerprint) != 64 or any(character not in '0123456789abcdef' for character in fingerprint):
                raise ValueError('Certificate SHA-256 fingerprint must contain 64 hexadecimal characters.')
            for field in ('not_before_utc', 'not_after_utc'):
                parsed = parse_utc(item[field])
                if parsed is None:
                    raise ValueError(f'Certificate {field} must be a valid ISO 8601 UTC timestamp.')
            if parse_utc(item['not_after_utc']) <= parse_utc(item['not_before_utc']):
                raise ValueError('Certificate not_after_utc must be later than not_before_utc.')
            certificates.append(CertificateEvidence(
                item['subject'].strip(), item['issuer'].strip(), ':'.join(
                    fingerprint[index:index + 2].upper() for index in range(0, 64, 2)
                ), item['not_before_utc'].strip(), item['not_after_utc'].strip(),
            ))
        return cls(
            data['name'].strip(), validate_target(data['target']),
            data['evidence_reference'].strip(), data['source'].strip(),
            data['mode'], tuple(transports), data['legacy_plaintext'],
            data['peer_identity_mapping'], data['certificate_trust'],
            data['certificate_lifecycle'], tuple(certificates),
        )

    def validate_target(self, target: str) -> None:
        if self.target != validate_target(target):
            raise ValueError(f'CIP Security evidence target {self.target} does not match assessment target {target}.')


def parse_utc(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def evaluate_cip_security(target: str, evidence: CIPSecurityEvidence | None,
                          as_of: datetime | None = None) -> dict:
    if evidence:
        evidence.validate_target(target)
    as_of = as_of or datetime.now(timezone.utc)
    if evidence is None:
        return {
            'evidence': None,
            'checks': [],
            'summary': 'Not assessed - no structured CIP Security evidence supplied.',
            'limitations': 'No network handshake or certificate validation was performed. '
                           'This is an operator-supplied configuration and lifecycle review.',
        }
    certificate_checks = []
    for certificate in evidence.certificates:
        not_before = parse_utc(certificate.not_before_utc)
        not_after = parse_utc(certificate.not_after_utc)
        if not_before is None or not_after is None:
            status = 'needs_review'
            detail = 'Certificate validity timestamps could not be evaluated.'
        elif as_of < not_before:
            status = 'needs_review'
            detail = 'Certificate is not yet valid at the assessment time.'
        elif as_of > not_after:
            status = 'finding_recorded'
            detail = 'Certificate is expired at the assessment time.'
        else:
            status = 'control_verified'
            detail = 'Certificate is within its recorded validity interval.'
        certificate_checks.append({
            'subject': certificate.subject,
            'issuer': certificate.issuer,
            'sha256_fingerprint': certificate.sha256_fingerprint,
            'status': status,
            'detail': detail,
            'not_before_utc': certificate.not_before_utc,
            'not_after_utc': certificate.not_after_utc,
        })
    findings = sum(check['status'] == 'finding_recorded' for check in certificate_checks)
    return {
        'evidence': {
            **asdict(evidence),
            'secure_transports': list(evidence.secure_transports),
            'certificates': [asdict(certificate) for certificate in evidence.certificates],
        },
        'checks': certificate_checks,
        'summary': (f"CIP Security evidence - Mode: {evidence.mode}; secure transports: {', '.join(evidence.secure_transports) or 'none recorded'}; "
                    f"legacy plaintext: {evidence.legacy_plaintext}; "
                    f"peer identity mapping: {evidence.peer_identity_mapping}; "
                    f"certificate trust: {evidence.certificate_trust}; "
                    f"certificate lifecycle: {evidence.certificate_lifecycle}; "
                    f"certificate findings: {findings}."),
        'limitations': 'This offline evidence does not prove active TLS/DTLS negotiation, trust-chain validity, '
                       'certificate deployment, revocation status or absence of legacy downgrade paths.',
    }
