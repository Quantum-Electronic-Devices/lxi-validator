"""The certificates of the fake device."""

from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, pkcs7
from cryptography.x509.oid import NameOID
from lxml import etree

SCHEMAS = "http://lxistandard.org/schemas"
XML = "application/xml"
PROBLEM = (
    f'<LXIProblemDetails xmlns="{SCHEMAS}/LXIProblemDetails/1.0"><Title>No</Title>'
    "</LXIProblemDetails>"
)
LIST = "/lxi/api/certificates"

type Answer = tuple[int, str, str | bytes, tuple[tuple[str, str], ...]]
type Item = x509.Certificate | x509.CertificateSigningRequest

REFUSAL: Answer = (400, XML, PROBLEM, ())
DONE: Answer = (200, "text/plain", "", ())


class FakeCertificates:
    """Follows all rules, except for those that a test puts into faults."""

    def __init__(self) -> None:
        self.faults: set[str] = set()
        self.items: dict[str, Item] = {"first": _sign(_name("Device"), [])}
        self.disabled: set[str] = set()
        self._count = 0

    def is_for(self, path: str) -> bool:
        return path.startswith((LIST, "/lxi/api/get-csr", "/lxi/api/create-certificate"))

    def answer(self, method: str, path: str, content: bytes) -> Answer:
        match method, path.removeprefix("/lxi/api/").split("/"):
            case "GET", ["certificates"]:
                return self._list()
            case "GET", ["get-csr"]:
                return self._create_request(content)
            case "PUT", ["create-certificate"]:
                return self._create_certificate(content)
            case "POST", ["certificates"]:
                return self._add(content)
            case "GET", ["certificates", guid] if guid in self.items:
                item = self.items[guid]
                if isinstance(item, x509.CertificateSigningRequest):
                    return _request(item)
                body = pkcs7.serialize_certificates([item], Encoding.DER)
                return 200, "application/cms", body, ()
            case "DELETE", ["certificates", guid] if guid in self.items and guid != "first":
                if "can't delete" in self.faults:
                    return REFUSAL
                if "keeps deleted" not in self.faults:
                    del self.items[guid]
                return DONE
            case "GET", ["certificates", guid, "enabled"] if guid in self.items:
                value = str(guid not in self.disabled).lower()
                literals = f'<LXILiterals xmlns="{SCHEMAS}/LXILiterals/1.0" value="{value}"/>'
                return 200, XML, literals, ()
            case "PUT", ["certificates", guid, "enabled"] if guid in self.items:
                if len(self.items.keys() - {"first"}) < 2:
                    # The device needs another certificate that is turned on
                    return REFUSAL
                if "ignores enabled" not in self.faults:
                    if etree.fromstring(content).get("value") == "true":
                        self.disabled.discard(guid)
                    else:
                        self.disabled.add(guid)
                return DONE
        return REFUSAL

    def _list(self) -> Answer:
        entries = "".join(
            f'<CertificateInfo GUID="{guid}" Type="{_get_type(guid, item)}" Enabled="true"/>'
            for guid, item in self.items.items()
        )
        body = (
            f'<LXICertificateList xmlns="{SCHEMAS}/LXICertificateList/1.0">{entries}'
            "</LXICertificateList>"
        )
        return 200, XML, body, ()

    def _store(self, item: Item) -> Answer:
        self._count += 1
        guid = f"new-{self._count}"
        self.items[guid] = item
        body = f'<LXICertificateRef xmlns="{SCHEMAS}/LXICertificateRef/1.0" GUID="{guid}"/>'
        return 200, XML, body, ()

    def _create_request(self, content: bytes) -> Answer:
        name, dns_names = self._parse(content)
        builder = x509.CertificateSigningRequestBuilder().subject_name(name)
        if dns_names:
            builder = builder.add_extension(x509.SubjectAlternativeName(dns_names), False)
        request = builder.sign(ec.generate_private_key(ec.SECP256R1()), SHA256())
        if "forgets requests" not in self.faults:
            self._store(request)
        answer = _request(request)
        return answer[:3] + ((),) if "no encoding" in self.faults else answer

    def _create_certificate(self, content: bytes) -> Answer:
        try:
            name, dns_names = self._parse(content)
        except etree.XMLSyntaxError:
            if "accepts everything" not in self.faults:
                return REFUSAL
            name, dns_names = _name("Device"), []
        return self._store(_sign(name, dns_names))

    def _parse(self, content: bytes) -> tuple[x509.Name, list[x509.DNSName]]:
        root = etree.fromstring(content)
        name = "Other" if "wrong name" in self.faults else root.findtext(".//{*}CommonName") or ""
        if "no DNS name" in self.faults:
            return _name(name), []
        return _name(name), [
            x509.DNSName(item.text or "") for item in root.iterfind("{*}AltDnsName")
        ]

    def _add(self, content: bytes) -> Answer:
        [certificate] = pkcs7.load_der_pkcs7_certificates(content)
        for guid, item in self.items.items():
            if isinstance(item, x509.CertificateSigningRequest) and _key(item) == _key(certificate):
                if "keeps requests" not in self.faults:
                    del self.items[guid]
                return self._store(certificate)
        return self._store(certificate) if "accepts everything" in self.faults else REFUSAL


def _get_type(guid: str, item: Item) -> str:
    if isinstance(item, x509.CertificateSigningRequest):
        return "CSR"
    return "IDevID" if guid == "first" else "LDevID"


def _request(request: x509.CertificateSigningRequest) -> Answer:
    headers = (("Content-Transfer-Encoding", "base64"),)
    return 200, "application/pkcs10", request.public_bytes(Encoding.PEM), headers


def _key(item: Item) -> bytes:
    return item.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _sign(name: x509.Name, dns_names: list[x509.DNSName]) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name)
    if dns_names:
        builder = builder.add_extension(x509.SubjectAlternativeName(dns_names), False)
    return (
        builder.public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, SHA256())
    )
