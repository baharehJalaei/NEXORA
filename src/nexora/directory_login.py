"""Optional per-organization Active Directory bind over validated LDAPS only."""
import json
import ssl
from importlib.util import find_spec
from pydantic import BaseModel, ConfigDict, Field
from .config import ROOT


class ServerProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]{1,253}$")
    port: int = Field(default=636, ge=1, le=65535)
    domain: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]+$")
    base_dn: str = Field(min_length=4)
    ca_file: str = Field(min_length=1)
    groups: dict[str, int] = Field(min_length=1)


def profile(code):
    path = ROOT / "local-data" / "ldap.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    return ServerProfile.model_validate(data[code]) if code in data else None


def status(code):
    try:
        config = profile(code)
        if not config:
            return {"state":"unconfigured"}
        if not find_spec("ldap3"):
            return {"state":"missing_library"}
        ssl.create_default_context(cafile=config.ca_file)
        return {"state":"configured","host":config.host,"port":config.port,
                "domain":config.domain,"groups":config.groups}
    except Exception:
        return {"state":"invalid"}


def authenticate(code, username, password):
    from ldap3 import Server, Tls, Connection, NONE, SUBTREE
    from ldap3.utils.conv import escape_filter_chars
    config = profile(code)
    if not config or not password:
        return []
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=config.ca_file, sni=config.host)
    server = Server(config.host, port=config.port, use_ssl=True, tls=tls, get_info=NONE,
                    connect_timeout=4)
    principal = username + "@" + config.domain
    conn = Connection(server, user=principal, password=password, auto_referrals=False,
                      receive_timeout=5, read_only=True, raise_exceptions=False)
    try:
        if not conn.bind():
            return []
        query = "(&(objectClass=user)(userPrincipalName=" + escape_filter_chars(principal) + "))"
        if not conn.search(config.base_dn, query, SUBTREE, attributes=["memberOf"], size_limit=2,
                           time_limit=4) or len(conn.entries) != 1 or conn.result["result"] != 0:
            return []
        groups = {dn.casefold() for dn in conn.entries[0]["memberOf"].values}
        return sorted({gid for dn,gid in config.groups.items() if dn.casefold() in groups})
    finally:
        conn.unbind()
